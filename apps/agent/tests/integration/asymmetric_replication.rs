//! Real multi-node TCP/mTLS end-to-end, fault-injection, SIGKILL catch-up,
//! Tier 2 `RS(2,1)` / `LRC(12,2,2)`, and `SelfHealer` safety-brake tests
//! for Gamja's 2-Tier Asymmetric Replication Protocol on `gamja-agent`.

use contracts::{
    ObjectService,
    agent::{AgentAdmin, SealSegmentRequest},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, BrakeReason, ErasureScheme, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReconcilePolicy, ReplicaGroupId, ReplicaId, ReplicaRole, SegmentId, ShardDigest, ShardKey,
        ShardMeta, ShardStore, StripeState,
    },
    routing::{OwnerEpoch, ShardId},
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{
        BlockConfig, EcSettings, MemoryLimits, ReplicationConfig, ReplicationPeer, ReplicationRole,
        StorageSettings,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use pool::{
    Pool,
    approval::{Owner, Runtime},
    replication::{
        CatchupLog, Clock, ClusterSnapshot, ErasureReader, LocalShardStore, ManifestStore,
        QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState, ReplicaApplier, SealRequest,
        SegmentSealer, SelfHealer, read_closed_segment_bytes, segment_id_for_ref,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, BlockClient, ClientConfig, ObjectClient, ReplicationClient, ServerConfig,
    ServerHandle,
    bootstrap::write_pki_files_atomic,
    pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop,
        unix_now_secs,
    },
    start_replication,
};
use volume::Limits;

const REPL_TOKEN: &str = "gamja-asymmetric-replication-test-token-32b";
const WRITER_HEX: &str = "11223344556677889900aabbccddeeff";
const WRITER_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const VOLUME_ID: VolumeId = VolumeId([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);

// ---------------------------------------------------------------------------
// Process, Port, Cert, and Pool Helpers
// ---------------------------------------------------------------------------

struct ProcessGuard(Child);

impl ProcessGuard {
    fn kill_and_wait(&mut self) {
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        assert!(!status.success(), "expected non-zero exit after SIGKILL");
    }

    fn terminate_and_wait(&mut self) {
        let pid = self.0.id().to_string();
        let out = Command::new("kill").args(["-TERM", &pid]).output().unwrap();
        assert!(
            out.status.success(),
            "SIGTERM failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let status = self.0.wait().unwrap();
        assert!(
            status.success(),
            "gamja-agent did not exit cleanly after SIGTERM ({status}): {}",
            self.drain_stderr()
        );
    }

    fn drain_stderr(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut stderr) = self.0.stderr.take() {
            let _ = stderr.read_to_string(&mut text);
        }
        text
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if thread::panicking() {
            let stderr = self.drain_stderr();
            if !stderr.is_empty() {
                eprintln!("child gamja-agent stderr:\n{stderr}");
            }
        }
    }
}

fn spawn_agent(config: &Path) -> ProcessGuard {
    ProcessGuard(
        Command::new(env!("CARGO_BIN_EXE_gamja-agent"))
            .args(["serve"])
            .arg(config)
            .env("GAMJA_METRICS_BIND", "off")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

fn make_agent_client(addr: SocketAddr, tls: Option<(&[u8], &[u8], &[u8])>) -> Result<AgentClient> {
    if let Some((ca, cert, key)) = tls {
        AgentClient::with_tls(ClientConfig::new(addr, REPL_TOKEN), ca, cert, key)
    } else {
        AgentClient::with_config(ClientConfig::new(addr, REPL_TOKEN))
    }
}

fn wait_agent_ready(proc: &mut ProcessGuard, addr: SocketAddr, tls: Option<(&[u8], &[u8], &[u8])>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = proc.0.try_wait().unwrap() {
            let stderr = proc.drain_stderr();
            panic!("gamja-agent exited early with {status}:\n{stderr}");
        }
        if let Ok(client) = make_agent_client(addr, tls)
            && client.status().is_ok()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "gamja-agent did not become ready at {addr}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn reserve_distinct_loopback_addrs(count: usize) -> Vec<SocketAddr> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap())
        .collect()
}

fn id_replica(n: u8) -> ReplicaId {
    let mut bytes = [0u8; 16];
    bytes[15] = n;
    ReplicaId(bytes)
}

fn id_group(n: u8) -> ReplicaGroupId {
    let mut bytes = [0u8; 16];
    bytes[15] = n;
    ReplicaGroupId(bytes)
}

fn id_segment(n: u8) -> SegmentId {
    let mut bytes = [0u8; 16];
    bytes[15] = n;
    SegmentId(bytes)
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}

fn small_limits() -> Limits {
    Limits::default()
}

fn create_pool_image(path: &Path) -> Result<()> {
    drop(Pool::create_image(path, 64 << 20, small_limits())?);
    Ok(())
}

fn open_shared_runtime(image: &Path) -> Result<Arc<Runtime>> {
    // Concurrent `Command::spawn` tests in the same process can briefly hold an
    // inherited fd across fork()->exec() on Unix before O_CLOEXEC takes effect.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match Owner::open_for_serving(
            std::slice::from_ref(&image.to_path_buf()),
            None,
            small_limits(),
        ) {
            Ok(owner) => return Ok(owner.into_runtime()),
            Err(Error::Conflict(msg))
                if msg.contains("device already owned") && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
}

struct DispatchWorkers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl DispatchWorkers {
    fn start(runtime: &Arc<Runtime>, count: usize) -> Self {
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                while !rt.is_closed_and_idle()? {
                    match rt.dispatch_batch(Duration::from_millis(10)) {
                        Ok(_) => {}
                        Err(Error::OutcomeUnknown(_)) => break,
                        Err(error) => return Err(error),
                    }
                }
                Ok(())
            }));
        }
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }

    fn shutdown(self) {
        let _ = self.runtime.close_admission();
        for handle in self.handles {
            let _ = handle.join();
        }
    }
}

struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: AtomicU64::new(start_ms),
        })
    }

    fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::AcqRel);
    }

    fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs.saturating_mul(1000));
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

struct CountingShardStore {
    inner: Arc<LocalShardStore>,
    get_calls: AtomicUsize,
}

impl CountingShardStore {
    fn new(inner: Arc<LocalShardStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            get_calls: AtomicUsize::new(0),
        })
    }

    fn reset(&self) {
        self.get_calls.store(0, Ordering::Release);
    }

    fn get_calls(&self) -> usize {
        self.get_calls.load(Ordering::Acquire)
    }
}

impl ShardStore for CountingShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        self.inner.put_shard(meta, input)
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.get_shard(key, output)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.get_shard_range(key, offset, length, output)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        self.inner.head_shard(key, verify_checksum)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.inner.delete_shard(key)
    }
}

struct TestPki {
    ca_pem: Vec<u8>,
    node_dirs: [PathBuf; 3],
    agent_cert: Vec<u8>,
    agent_key: Vec<u8>,
    admin_cert: Vec<u8>,
    admin_key: Vec<u8>,
    csi_cert: Vec<u8>,
    csi_key: Vec<u8>,
    csi_writer: [u8; 16],
    rogue_cert: Vec<u8>,
    rogue_key: Vec<u8>,
}

fn generate_spiffe_mtls_pki(dir: &Path) -> Result<TestPki> {
    let now = unix_now_secs();
    let (_, ca) = CaAuthority::generate("repl-test-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();

    let sign = |ca: &CaAuthority,
                serial: u64,
                role: PeerRole,
                node_id: &str|
     -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        Ok((leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };

    let mut dirs = Vec::with_capacity(3);
    for idx in 1..=3usize {
        let (cert, key) = sign(&ca, idx as u64 + 1, PeerRole::Agent, &format!("node-{idx}"))?;
        let node_dir = dir.join(format!("pki-node-{idx}"));
        write_pki_files_atomic(&node_dir, &ca_pem, &cert, &key)?;
        dirs.push(node_dir);
    }

    let (agent_cert, agent_key) = sign(&ca, 10, PeerRole::Agent, "peer-probe-1")?;
    let (admin_cert, admin_key) = sign(&ca, 11, PeerRole::CliAdmin, "cli-admin-1")?;
    let (csi_cert, csi_key) = sign(&ca, 12, PeerRole::CsiNode, "csi-node-1")?;
    let csi_writer = transport::peer_writer_identity(&csi_cert)?;

    let (_, untrusted_ca) = CaAuthority::generate("untrusted-ca", now)?;
    let (rogue_cert, rogue_key) = sign(&untrusted_ca, 20, PeerRole::Agent, "rogue-1")?;

    Ok(TestPki {
        ca_pem,
        node_dirs: dirs.try_into().unwrap(),
        agent_cert,
        agent_key,
        admin_cert,
        admin_key,
        csi_cert,
        csi_key,
        csi_writer,
        rogue_cert,
        rogue_key,
    })
}

struct AgentNodeFixture {
    root: PathBuf,
    image: PathBuf,
    config_path: PathBuf,
    config: AgentConfig,
    shards: PathBuf,
    catchup: PathBuf,
}

struct AgentNodeSpec<'a> {
    idx: usize,
    role: ReplicationRole,
    term: u64,
    bind: SocketAddr,
    writer_id: [u8; 16],
    peers: &'a [(usize, SocketAddr)],
    tls_dir: Option<&'a Path>,
}

fn prepare_agent_node(base: &Path, spec: AgentNodeSpec<'_>) -> AgentNodeFixture {
    prepare_agent_node_with_capacity(base, spec, 64 << 20)
}

fn prepare_agent_node_with_capacity(
    base: &Path,
    spec: AgentNodeSpec<'_>,
    capacity_bytes: u64,
) -> AgentNodeFixture {
    let AgentNodeSpec {
        idx,
        role,
        term,
        bind,
        writer_id,
        peers,
        tls_dir,
    } = spec;
    let root = base.join(format!("node-{idx}"));
    fs::create_dir_all(&root).unwrap();
    let image = root.join("pool.img");
    {
        let pool = Pool::create_image(&image, capacity_bytes, small_limits()).unwrap();
        let blk = pool.block_owner(ShardId(1));
        blk.create(VOLUME_ID, OwnerEpoch(1), (32 * SECTOR_BYTES) as u64)
            .unwrap();
        blk.grant(
            VOLUME_ID,
            OwnerEpoch(1),
            Attachment {
                generation: 1,
                writer: writer_id,
            },
        )
        .unwrap();
    }

    let shards = root.join("shards");
    let catchup = root.join("catchup");
    let repl_peers = peers
        .iter()
        .map(|&(peer_idx, peer_addr)| ReplicationPeer {
            replica_id: id_replica(peer_idx as u8),
            node: format!("node-{peer_idx}"),
            rack: Some(format!("rack-{peer_idx}")),
            pool: None,
            address: peer_addr,
            quorum: true,
            backing_devices: Vec::new(),
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        })
        .collect();

    let config = AgentConfig {
        node_id: format!("node-{idx}"),
        rack: format!("rack-{idx}"),
        replica_id: Some(id_replica(idx as u8)),
        devices: vec![image.clone()],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: bind,
        advertise_addr: None,
        metrics_bind: None,
        heartbeat_interval_ms: 5_000,
        limits: MemoryLimits::default(),
        storage: StorageSettings::default(),
        gc: gamja_agent::config::GcSettings::default(),
        ec: gamja_agent::config::EcSettings::default(),
        max_blocking_workers: 4,
        drain_timeout_seconds: 15,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: tls_dir.map(Path::to_path_buf),
        token: Some(REPL_TOKEN.to_owned()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: false,
        shares_enabled: false,
        buckets: BTreeMap::new(),
        nfs_root: None,
        block: Some(BlockConfig {
            shard: 1,
            local_writer: tls_dir.is_none().then(|| WRITER_HEX.to_owned()),
            admin_identity: None,
            cold: None,
            standalone_attachment_recovery: false,
        }),
        replication: Some(ReplicationConfig {
            replica_id: id_replica(idx as u8),
            group_id: id_group(1),
            role,
            term,
            shard_directory: shards.clone(),
            catchup_directory: catchup.clone(),
            max_catchup_bytes: 64 << 20,
            rpc_timeout_ms: 2_500,
            backing_devices: Vec::new(),
            peers: repl_peers,
            erasure: ErasureScheme::RS_2_1,
            reconcile: ReconcilePolicy {
                grace_window_secs: 0,
                sweep_interval_ms: 0,
                verify_checksums_on_scrub: true,
                ..ReconcilePolicy::default()
            },
        }),
    };

    let config_path = root.join("agent.toml");
    let toml_text = toml::to_string_pretty(&config).unwrap();
    fs::write(&config_path, toml_text).unwrap();

    AgentNodeFixture {
        root,
        image,
        config_path,
        config,
        shards,
        catchup,
    }
}

fn find_first_shard_file(shard_root: &Path) -> Option<PathBuf> {
    for bucket in fs::read_dir(shard_root).ok()? {
        let bucket = bucket.ok()?;
        if !bucket.file_type().ok()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(bucket.path()).ok()? {
            let entry = entry.ok()?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".shard") && !name.starts_with(".tmp-"))
            {
                return Some(entry.path());
            }
        }
    }
    None
}

fn flip_shard_payload_byte(path: &Path) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(4096 + 17)).unwrap();
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0xa5;
    file.seek(SeekFrom::Start(4096 + 17)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
}

// ---------------------------------------------------------------------------
// Test 1a: Real 3-Node `gamja-agent` Cluster — Tier 1 Quorum, 1-Down OK,
//          Real SIGKILL + FetchLog Catch-Up Parity, Tier 2 RS(2,1) Seal + Bit-Rot Heal
// ---------------------------------------------------------------------------

#[test]
fn three_node_daemon_tier1_quorum_sigkill_catchup_rs_bitrot_heal_and_cli() {
    let dir = tempfile::tempdir().unwrap();
    let addrs = reserve_distinct_loopback_addrs(3);
    let (addr1, addr2, addr3) = (addrs[0], addrs[1], addrs[2]);

    let node1 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 1,
            role: ReplicationRole::Primary,
            term: 1,
            bind: addr1,
            writer_id: WRITER_ID,
            peers: &[(2, addr2), (3, addr3)],
            tls_dir: None,
        },
    );
    let node2 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 2,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr2,
            writer_id: WRITER_ID,
            peers: &[(1, addr1), (3, addr3)],
            tls_dir: None,
        },
    );
    let node3 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 3,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr3,
            writer_id: WRITER_ID,
            peers: &[(1, addr1), (2, addr2)],
            tls_dir: None,
        },
    );

    let mut proc2 = spawn_agent(&node2.config_path);
    let mut proc3 = spawn_agent(&node3.config_path);
    wait_agent_ready(&mut proc2, addr2, None);
    wait_agent_ready(&mut proc3, addr3, None);
    let primary = AgentNode::start(node1.config.clone()).unwrap();

    let admin1 = AgentClient::with_config(ClientConfig::new(addr1, REPL_TOKEN)).unwrap();
    let status1 = admin1.replication_status().unwrap().unwrap();
    assert_eq!(status1.role, ReplicaRole::Primary);
    assert_eq!(status1.term, AuthorityTerm(1));
    assert!(!status1.fenced);
    assert_eq!(status1.peers.len(), 2);

    // Real Block writes through Primary -> Tier 1 quorum commits to Followers 2 & 3!
    let access = Access {
        volume: VOLUME_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: WRITER_ID,
        },
    };
    let client = BlockClient::with_config(ClientConfig::new(addr1, REPL_TOKEN)).unwrap();
    let payload_a = pattern_bytes(8 * SECTOR_BYTES, 0x11);
    client.write(access, 0, &payload_a).unwrap();
    client.flush(access).unwrap();

    let order_a = admin1
        .replication_status()
        .unwrap()
        .unwrap()
        .committed_order;
    assert!(order_a >= 1, "expected committed_order >= 1, got {order_a}");

    // Real-process SIGKILL on Follower 3 (1-of-3 down -> Primary still commits with 2/3 quorum!).
    proc3.kill_and_wait();

    let payload_b = pattern_bytes(8 * SECTOR_BYTES, 0x42);
    client
        .write(access, (8 * SECTOR_BYTES) as u64, &payload_b)
        .unwrap();
    client.flush(access).unwrap();

    let order_b = admin1
        .replication_status()
        .unwrap()
        .unwrap()
        .committed_order;
    assert!(
        order_b > order_a,
        "1-down quorum write must advance committed_order"
    );

    // Restart SIGKILLed Follower 3 -> must catch up automatically via FetchLog on startup!
    let mut proc3 = spawn_agent(&node3.config_path);
    wait_agent_ready(&mut proc3, addr3, None);

    let admin3 = AgentClient::with_config(ClientConfig::new(addr3, REPL_TOKEN)).unwrap();
    let status3 = admin3.replication_status().unwrap().unwrap();
    assert_eq!(
        status3.applied_order, order_b,
        "restarted follower must catch up to primary committed_order via FetchLog"
    );

    // Tier 2 RS(2,1) seal across all 3 live agents over real TCP!
    let seg_id = id_segment(0x2a);
    let seg_bytes = pattern_bytes(192 * 1024, 0x73);
    let manifest = primary
        .seal_segment_bytes(seg_id, &seg_bytes, Some(ErasureScheme::RS_2_1))
        .unwrap();
    assert_eq!(manifest.manifest_epoch, 1);
    assert!(manifest.hot_local_released);
    assert_eq!(manifest.shards.len(), 3);

    // Inject on-disk BLAKE3 bit-rot in Follower 2's shard and trigger reconcile on Primary via RPC!
    let victim_shard = find_first_shard_file(&node2.shards)
        .expect("follower 2 must store one RS(2,1) shard after seal");
    flip_shard_payload_byte(&victim_shard);

    let heal = admin1.trigger_reconcile().unwrap();
    assert_eq!(heal.stripes_scanned, 1);
    assert_eq!(heal.stripes_degraded, 1);
    assert_eq!(heal.stripes_repaired, 1);
    assert_eq!(heal.corrupt_shards_healed, 1);
    assert_eq!(heal.shards_repaired, 1);
    assert!(heal.brake_triggered.is_none());

    // Second reconcile must see a completely healthy stripe.
    let healthy = admin1.trigger_reconcile().unwrap();
    assert_eq!(healthy.stripes_healthy, 1);
    assert_eq!(healthy.stripes_degraded, 0);
    assert_eq!(healthy.shards_repaired, 0);

    // Followers must reject reconcile fail-closed (single-writer Tier 1 manifest authority).
    let admin2 = AgentClient::with_config(ClientConfig::new(addr2, REPL_TOKEN)).unwrap();
    assert!(admin2.trigger_reconcile().is_err());

    // Cleanly drain Primary first, then Followers -> zero lingering Arcs, clean exit 0!
    drop(client);
    primary.shutdown().unwrap();
    proc2.terminate_and_wait();
    proc3.terminate_and_wait();

    // Verify exact byte-for-byte Block parity across ALL 3 drained Pools (including SIGKILLed node3!).
    let mut expected = payload_a;
    expected.extend_from_slice(&payload_b);
    for image in [&node1.image, &node2.image, &node3.image] {
        let offline =
            pool::OfflinePool::open(std::slice::from_ref(image), None, small_limits()).unwrap();
        let blk = offline.block_owner(ShardId(1));
        let mut actual = vec![0u8; 16 * SECTOR_BYTES];
        blk.read(access, 0, &mut actual).unwrap();
        assert_eq!(
            actual,
            expected,
            "byte-for-byte Block parity mismatch on {}",
            image.display()
        );
    }

    // Verify persisted StripeManifest epoch=2 & Sealed state on Primary and SIGKILL-restarted Follower 3!
    for (image, shard_dir) in [(&node1.image, &node1.shards), (&node3.image, &node3.shards)] {
        let offline =
            pool::OfflinePool::open(std::slice::from_ref(image), None, small_limits()).unwrap();
        let state = ReplState::new(offline.raw_store());
        let stripes = state.list_stripe_manifests(None, 64).unwrap();
        assert_eq!(stripes.len(), 1);
        assert_eq!(stripes[0].manifest_epoch, 2);
        assert_eq!(stripes[0].state, StripeState::Sealed);
        assert!(find_first_shard_file(shard_dir).is_some());
    }

    // Verify placement planning contracts directly.
    let targets: Vec<ReplicaTarget> = (1..=4u8)
        .map(|i| ReplicaTarget {
            replica: id_replica(i),
            pool: format!("{i:032x}"),
            node: format!("node-{i}"),
            zone: None,
            rack: Some(format!("rack-{i}")),
            backing_devices: vec![format!("nvme-{i}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        })
        .collect();
    let quorum_plan =
        placement::replication::plan_quorum_group(id_group(9), 3, 1 << 20, &targets).unwrap();
    assert_eq!(quorum_plan.quorum_size, 2);
    assert_eq!(quorum_plan.members.len(), 3);

    let stripe_plan = placement::replication::plan_erasure_stripe(
        id_segment(9),
        ErasureScheme::RS_2_1,
        96 * 1024,
        &targets,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(stripe_plan.placements.len(), 3);
    assert_eq!(stripe_plan.shard_bytes, 96 * 1024);
    let _ = (&node1.root, &node2.catchup, &node3.shards);
}

// ---------------------------------------------------------------------------
// Test 1b: 3-Node Tier 1 Quorum over Real TCP — 2-Down Fails Closed with
//          OutcomeUnknown Without Advancing Visible State
// ---------------------------------------------------------------------------

#[test]
fn tier1_quorum_two_down_over_tcp_fails_closed_outcome_unknown_without_advancing_visible()
-> Result<()> {
    const DS: DatasetId = DatasetId(21);
    let dir = tempfile::tempdir()?;
    let group = id_group(2);

    let img_p = dir.path().join("primary.img");
    let img_f1 = dir.path().join("f1.img");
    let img_f2 = dir.path().join("f2.img");
    for p in [&img_p, &img_f1, &img_f2] {
        create_pool_image(p)?;
    }

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let st_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
    let st_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));

    let cl_p = Arc::new(CatchupLog::open(
        dir.path().join("cl-p"),
        rt_p.pool().raw_store(),
        4 << 20,
    )?);
    let cl_f1 = Arc::new(CatchupLog::open(
        dir.path().join("cl-f1"),
        rt_f1.pool().raw_store(),
        4 << 20,
    )?);
    let cl_f2 = Arc::new(CatchupLog::open(
        dir.path().join("cl-f2"),
        rt_f2.pool().raw_store(),
        4 << 20,
    )?);

    let app_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        st_f1,
        cl_f1,
    )?);
    let app_f2 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        st_f2,
        cl_f2,
    )?);

    let srv_f1 = start_replication(
        ServerConfig::loopback(0, REPL_TOKEN),
        Some(app_f1.clone()),
        None,
    )?;
    let srv_f2 = start_replication(
        ServerConfig::loopback(0, REPL_TOKEN),
        Some(app_f2.clone()),
        None,
    )?;

    let mut cli1_cfg = ClientConfig::new(srv_f1.address(), REPL_TOKEN);
    cli1_cfg.timeout = Duration::from_secs(2);
    let mut cli2_cfg = ClientConfig::new(srv_f2.address(), REPL_TOKEN);
    cli2_cfg.timeout = Duration::from_secs(2);

    let cli_f1 = Arc::new(ReplicationClient::with_config(id_replica(2), cli1_cfg)?);
    let cli_f2 = Arc::new(ReplicationClient::with_config(id_replica(3), cli2_cfg)?);

    let mut qcfg = QuorumConfig::new(group, id_replica(1), AuthorityTerm(1));
    qcfg.rpc_timeout = Duration::from_secs(2);
    let coord = QuorumCoordinator::new(
        qcfg,
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "node-2".into(),
                client: cli_f1,
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "node-3".into(),
                client: cli_f2,
            },
        ],
        st_p,
        cl_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    // 3/3 online -> commits cleanly.
    rt_p.user_objects()
        .put_object_bytes(DS, "k1", b"alpha", ObjectCondition::Missing, &[])?;
    assert_eq!(rt_p.last_order(), 1);
    assert_eq!(rt_f1.last_order(), 1);
    assert_eq!(rt_f2.last_order(), 1);

    // Stop Follower 3 (1/3 down -> 2/3 quorum still commits!).
    srv_f2.shutdown()?;
    rt_p.user_objects()
        .put_object_bytes(DS, "k2", b"beta", ObjectCondition::Missing, &[])?;
    assert_eq!(rt_p.last_order(), 2);
    assert_eq!(rt_f1.last_order(), 2);

    // Stop Follower 2 too (2/3 down -> quorum lost!).
    srv_f1.shutdown()?;
    let visible_before = rt_p.visible_sequences();
    let order_before = rt_p.last_order();

    let err = rt_p
        .user_objects()
        .put_object_bytes(
            DS,
            "k3",
            b"gamma-uncommitted",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap_err();
    assert!(
        matches!(err, Error::OutcomeUnknown(_)),
        "2-down quorum loss must fail closed with OutcomeUnknown, got {err:?}"
    );
    assert_eq!(
        rt_p.visible_sequences(),
        visible_before,
        "failed quorum commit must NEVER advance visible_sequences"
    );
    assert_eq!(
        rt_p.last_order(),
        order_before,
        "failed quorum commit must NEVER advance last_order"
    );
    assert!(
        rt_p.require_healthy().is_err(),
        "primary runtime must be fenced after quorum OutcomeUnknown"
    );

    workers.shutdown();
    coord.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 2: Split-Brain Stale-Term Write Rejection & ReadFence Durable Step-Down
// ---------------------------------------------------------------------------

#[test]
fn split_brain_stale_term_write_rejection_and_read_fence_durable_step_down() -> Result<()> {
    const DS: DatasetId = DatasetId(22);

    // Part A: ReadFence discovers higher term over real TCP -> durable step-down,
    // blocks subsequent writes cleanly, and refuses restart at stale term!
    {
        let dir = tempfile::tempdir()?;
        let group = id_group(3);
        let img_p = dir.path().join("primary.img");
        let img_f1 = dir.path().join("f1.img");
        let img_f2 = dir.path().join("f2.img");
        for p in [&img_p, &img_f1, &img_f2] {
            create_pool_image(p)?;
        }

        let rt_p = open_shared_runtime(&img_p)?;
        let rt_f1 = open_shared_runtime(&img_f1)?;
        let rt_f2 = open_shared_runtime(&img_f2)?;

        let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
        let st_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
        let st_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));

        let cl_p = Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            rt_p.pool().raw_store(),
            4 << 20,
        )?);
        let cl_f1 = Arc::new(CatchupLog::open(
            dir.path().join("cl-f1"),
            rt_f1.pool().raw_store(),
            4 << 20,
        )?);
        let cl_f2 = Arc::new(CatchupLog::open(
            dir.path().join("cl-f2"),
            rt_f2.pool().raw_store(),
            4 << 20,
        )?);

        let app_f1 = Arc::new(ReplicaApplier::new(
            group,
            id_replica(2),
            rt_f1.clone(),
            st_f1,
            cl_f1,
        )?);
        let app_f2 = Arc::new(ReplicaApplier::new(
            group,
            id_replica(3),
            rt_f2.clone(),
            st_f2,
            cl_f2,
        )?);
        let srv_f1 = start_replication(ServerConfig::loopback(0, REPL_TOKEN), Some(app_f1), None)?;
        let srv_f2 = start_replication(ServerConfig::loopback(0, REPL_TOKEN), Some(app_f2), None)?;

        let cli_f1 = Arc::new(ReplicationClient::with_config(
            id_replica(2),
            ClientConfig::new(srv_f1.address(), REPL_TOKEN),
        )?);
        let cli_f2 = Arc::new(ReplicationClient::with_config(
            id_replica(3),
            ClientConfig::new(srv_f2.address(), REPL_TOKEN),
        )?);

        let coord = QuorumCoordinator::new(
            QuorumConfig::new(group, id_replica(1), AuthorityTerm(2)),
            vec![
                QuorumPeer {
                    replica: id_replica(2),
                    node: "node-2".into(),
                    client: cli_f1.clone(),
                },
                QuorumPeer {
                    replica: id_replica(3),
                    node: "node-3".into(),
                    client: cli_f2.clone(),
                },
            ],
            st_p.clone(),
            cl_p.clone(),
            0,
            AuthorityTerm::ZERO,
        )?;
        rt_p.attach_quorum(coord.clone())?;
        let workers = DispatchWorkers::start(&rt_p, 1);

        rt_p.user_objects().put_object_bytes(
            DS,
            "before-fence",
            b"ok",
            ObjectCondition::Missing,
            &[],
        )?;
        rt_p.read_fence()?;

        // Simulate a newly elected leader at term 3 winning a quorum (fencing BOTH Followers)
        // over real TCP, guaranteeing quorum intersection with the deposed Primary!
        for cli in [&cli_f1, &cli_f2] {
            let reply = cli.read_fence(ReadFenceRequest {
                group,
                term: AuthorityTerm(3),
                leader: id_replica(4),
                read_order: 1,
            })?;
            assert!(matches!(
                reply,
                ReadFenceReply::Confirmed {
                    term: AuthorityTerm(3),
                    ..
                }
            ));
        }

        // Old Primary (term 2) executes ReadFence -> receives StaleTerm(3) -> durable step-down!
        let fence_err = rt_p.read_fence().unwrap_err();
        assert!(
            matches!(fence_err, Error::Conflict(_)),
            "expected Conflict on stale-term ReadFence, got {fence_err:?}"
        );
        assert!(coord.is_stepped_down());
        assert_eq!(coord.current_term(), AuthorityTerm(3));

        // Subsequent write on deposed Primary fails cleanly before local disk mutation.
        let write_err = rt_p
            .user_objects()
            .put_object_bytes(DS, "after-stepdown", b"nope", ObjectCondition::Missing, &[])
            .unwrap_err();
        assert!(matches!(write_err, Error::Conflict(_)));

        workers.shutdown();
        coord.shutdown();
        assert_eq!(
            st_p.load_meta()?.unwrap().current_term,
            AuthorityTerm(3),
            "step-down term must be durably persisted"
        );
        srv_f1.shutdown()?;
        srv_f2.shutdown()?;
        drop((rt_p, rt_f1, rt_f2, coord, st_p, cl_p));

        // Reopening deposed Primary at stale term 2 MUST fail closed!
        let rt_reopened = open_shared_runtime(&img_p)?;
        let st_reopened = Arc::new(ReplState::new(rt_reopened.pool().raw_store()));
        let cl_reopened = Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            rt_reopened.pool().raw_store(),
            4 << 20,
        )?);
        let stale_start = QuorumCoordinator::new(
            QuorumConfig::new(group, id_replica(1), AuthorityTerm(2)),
            Vec::new(),
            st_reopened,
            cl_reopened,
            rt_reopened.last_order(),
            AuthorityTerm(rt_reopened.last_term()),
        );
        assert!(
            matches!(stale_start, Err(Error::Conflict(_))),
            "restarting Primary below durable term 3 must fail closed"
        );
    }

    // Part B: Stale-term write rejection on ReplicateBatch over real TCP.
    {
        let dir = tempfile::tempdir()?;
        let group = id_group(4);
        let img_p = dir.path().join("primary.img");
        let img_f1 = dir.path().join("f1.img");
        let img_f2 = dir.path().join("f2.img");
        for p in [&img_p, &img_f1, &img_f2] {
            create_pool_image(p)?;
        }

        let rt_p = open_shared_runtime(&img_p)?;
        let rt_f1 = open_shared_runtime(&img_f1)?;
        let rt_f2 = open_shared_runtime(&img_f2)?;

        let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
        let st_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
        let st_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));

        let cl_p = Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            rt_p.pool().raw_store(),
            4 << 20,
        )?);
        let cl_f1 = Arc::new(CatchupLog::open(
            dir.path().join("cl-f1"),
            rt_f1.pool().raw_store(),
            4 << 20,
        )?);
        let cl_f2 = Arc::new(CatchupLog::open(
            dir.path().join("cl-f2"),
            rt_f2.pool().raw_store(),
            4 << 20,
        )?);

        let app_f1 = Arc::new(ReplicaApplier::new(
            group,
            id_replica(2),
            rt_f1.clone(),
            st_f1,
            cl_f1,
        )?);
        let app_f2 = Arc::new(ReplicaApplier::new(
            group,
            id_replica(3),
            rt_f2.clone(),
            st_f2,
            cl_f2,
        )?);
        let srv_f1 = start_replication(ServerConfig::loopback(0, REPL_TOKEN), Some(app_f1), None)?;
        let srv_f2 = start_replication(ServerConfig::loopback(0, REPL_TOKEN), Some(app_f2), None)?;

        let cli_f1 = Arc::new(ReplicationClient::with_config(
            id_replica(2),
            ClientConfig::new(srv_f1.address(), REPL_TOKEN),
        )?);
        let cli_f2 = Arc::new(ReplicationClient::with_config(
            id_replica(3),
            ClientConfig::new(srv_f2.address(), REPL_TOKEN),
        )?);

        let coord = QuorumCoordinator::new(
            QuorumConfig::new(group, id_replica(1), AuthorityTerm(4)),
            vec![
                QuorumPeer {
                    replica: id_replica(2),
                    node: "node-2".into(),
                    client: cli_f1.clone(),
                },
                QuorumPeer {
                    replica: id_replica(3),
                    node: "node-3".into(),
                    client: cli_f2.clone(),
                },
            ],
            st_p.clone(),
            cl_p,
            0,
            AuthorityTerm::ZERO,
        )?;
        rt_p.attach_quorum(coord.clone())?;
        let workers = DispatchWorkers::start(&rt_p, 1);

        // Advance BOTH followers to term 5 via TCP ReadFence before stale Primary writes!
        for cli in [&cli_f1, &cli_f2] {
            let reply = cli.read_fence(ReadFenceRequest {
                group,
                term: AuthorityTerm(5),
                leader: id_replica(9),
                read_order: 0,
            })?;
            assert!(matches!(
                reply,
                ReadFenceReply::Confirmed {
                    term: AuthorityTerm(5),
                    ..
                }
            ));
        }

        let visible_before = rt_p.visible_sequences();
        let err = rt_p
            .user_objects()
            .put_object_bytes(
                DS,
                "stale-term-write",
                b"rejected",
                ObjectCondition::Missing,
                &[],
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(_)),
            "stale-term ReplicateBatch must fail closed with OutcomeUnknown, got {err:?}"
        );
        assert_eq!(rt_p.visible_sequences(), visible_before);
        assert!(coord.is_stepped_down());
        assert_eq!(coord.current_term(), AuthorityTerm(5));

        workers.shutdown();
        coord.shutdown();
        assert_eq!(st_p.load_meta()?.unwrap().current_term, AuthorityTerm(5));
        srv_f1.shutdown()?;
        srv_f2.shutdown()?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 3: Tier 2 LRC(12,2,2) Seal over 16 Real TCP ShardStores + Degraded
//         Read + Exact Local k/l=6 XOR Repair + BLAKE3 Bit-Rot Auto-Heal
// ---------------------------------------------------------------------------

#[test]
fn tier2_lrc_12_2_2_seal_degraded_read_local_xor_repair_and_bitrot_heal_over_tcp() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let meta_img = dir.path().join("meta.img");
    let meta_pool = Pool::create_image(&meta_img, 64 << 20, small_limits())?;
    let store = meta_pool.raw_store();
    let repl_state = Arc::new(ReplState::new(store.clone()));

    let mut local_stores = Vec::with_capacity(16);
    let mut counting_stores = Vec::with_capacity(16);
    let mut servers: Vec<Option<ServerHandle>> = Vec::with_capacity(16);
    let mut targets = Vec::with_capacity(16);
    let mut client_map = BTreeMap::<ReplicaId, Arc<dyn ShardStore>>::new();

    for i in 1..=16u8 {
        let rep = id_replica(i);
        let local = Arc::new(LocalShardStore::open(
            rep,
            dir.path().join(format!("shards-{i:02}")),
            store.clone(),
        )?);
        let counting = CountingShardStore::new(local.clone());
        let srv = start_replication(
            ServerConfig::loopback(0, REPL_TOKEN),
            None,
            Some(counting.clone()),
        )?;
        let client = Arc::new(ReplicationClient::with_config(
            rep,
            ClientConfig::new(srv.address(), REPL_TOKEN),
        )?);
        targets.push(ReplicaTarget {
            replica: rep,
            pool: format!("{i:032x}"),
            node: format!("node-{i:02}"),
            zone: None,
            rack: Some(format!("rack-{}", (i - 1) % 4)),
            backing_devices: vec![format!("nvme-{i:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        });
        client_map.insert(rep, client);
        local_stores.push(local);
        counting_stores.push(counting);
        servers.push(Some(srv));
    }

    // Seal a 384 KiB immutable segment using LRC(12,2,2) across 16 real TCP servers.
    let segment = id_segment(0x55);
    let segment_data = pattern_bytes(384 * 1024, 0x91);
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("sealer-scratch"))?;
    let manifest = sealer.seal_bytes(
        &segment_data,
        SealRequest {
            group: id_group(5),
            segment,
            scheme: ErasureScheme::LRC_12_2_2,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &client_map,
            manifests: repl_state.as_ref(),
        },
    )?;
    assert_eq!(manifest.shards.len(), 16);
    assert_eq!(manifest.shard_bytes, 32 * 1024);
    assert!(manifest.hot_local_released);
    assert_eq!(manifest.state, StripeState::Sealed);

    // Shut down the TCP server holding shard 0 -> test exact k/l = 6 local-XOR repair!
    let shard0_replica = manifest.shards[0].replica;
    let shard0_idx = (shard0_replica.0[15] - 1) as usize;
    let shard0_addr = servers[shard0_idx].as_ref().unwrap().address();
    servers[shard0_idx].take().unwrap().shutdown()?;

    for c in &counting_stores {
        c.reset();
    }
    let reader = ErasureReader::new(store.clone(), client_map.clone());
    let mut repaired_shard0 = Vec::new();
    let repair_report = reader.read_shard_repaired(&manifest, 0, &mut repaired_shard0)?;
    assert_eq!(repaired_shard0, segment_data[..32 * 1024]);
    assert!(repair_report.degraded);
    assert!(repair_report.local_lrc_repair);
    assert_eq!(repair_report.shards_read.len(), 6);
    let total_tcp_gets: usize = counting_stores.iter().map(|c| c.get_calls()).sum();
    assert_eq!(
        total_tcp_gets, 6,
        "LRC(12,2,2) single-shard repair must read exactly k/l = 6 shards over TCP"
    );

    // Shut down 2 more shards (shard 6 in group 1 + global parity shard 14 -> 3 simultaneous losses!)
    // and verify full degraded segment read recovers exact 384 KiB segment!
    let extra_down: Vec<usize> = [6usize, 14]
        .into_iter()
        .map(|s| (manifest.shards[s].replica.0[15] - 1) as usize)
        .collect();
    for &idx in &extra_down {
        servers[idx].take().unwrap().shutdown()?;
    }
    let (recovered_seg, seg_report) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(recovered_seg, segment_data);
    assert!(seg_report.degraded);

    // Bring all 3 stopped TCP servers back online (on fresh ports -> refresh client_map)
    // and inject on-disk BLAKE3 bit-rot on shard 3 -> verify SelfHealer auto-heals over TCP!
    let mut restart_indices = vec![shard0_idx];
    restart_indices.extend_from_slice(&extra_down);
    for idx in restart_indices {
        let srv = start_replication(
            ServerConfig::loopback(0, REPL_TOKEN),
            None,
            Some(counting_stores[idx].clone()),
        )?;
        let rep = id_replica((idx + 1) as u8);
        let client = Arc::new(ReplicationClient::with_config(
            rep,
            ClientConfig::new(srv.address(), REPL_TOKEN),
        )?);
        client_map.insert(rep, client);
        servers[idx] = Some(srv);
    }
    let _ = shard0_addr;

    let shard3_replica = manifest.shards[3].replica;
    let shard3_store = &local_stores[(shard3_replica.0[15] - 1) as usize];
    let shard3_path = shard3_store.shard_path(ShardKey {
        segment,
        shard_index: 3,
    });
    flip_shard_payload_byte(&shard3_path);

    let healer = SelfHealer::new(
        store,
        ReconcilePolicy {
            grace_window_secs: 0,
            verify_checksums_on_scrub: true,
            ..ReconcilePolicy::default()
        },
        ManualClock::new(1_000),
    )?;
    let snapshot = ClusterSnapshot {
        targets,
        stores: client_map.clone(),
    };
    let report = healer.sweep(repl_state.as_ref(), &snapshot)?;
    assert_eq!(report.stripes_repaired, 1);
    assert_eq!(report.corrupt_shards_healed, 1);
    assert_eq!(report.shards_repaired, 1);
    assert!(report.brake_triggered.is_none());

    let updated = repl_state.get_manifest(segment)?.unwrap();
    assert_eq!(updated.manifest_epoch, 2);
    // Verify scrubbed HeadShard passes after bit-rot auto-heal.
    client_map[&shard3_replica].head_shard(
        ShardKey {
            segment,
            shard_index: 3,
        },
        true,
    )?;

    for srv in servers.into_iter().flatten() {
        srv.shutdown()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 4: SelfHealer All 3 Safety Brakes Over Real TCP ShardStores
// ---------------------------------------------------------------------------

#[test]
fn self_healer_all_three_safety_brakes_over_real_tcp() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let meta_img = dir.path().join("meta.img");
    let meta_pool = Pool::create_image(&meta_img, 64 << 20, small_limits())?;
    let store = meta_pool.raw_store();
    let repl_state = Arc::new(ReplState::new(store.clone()));

    let mut local_stores = Vec::with_capacity(4);
    let mut servers = Vec::with_capacity(4);
    let mut targets = Vec::with_capacity(4);
    let mut stores = BTreeMap::<ReplicaId, Arc<dyn ShardStore>>::new();

    for i in 1..=4u8 {
        let rep = id_replica(i);
        let local = Arc::new(LocalShardStore::open(
            rep,
            dir.path().join(format!("shards-{i}")),
            store.clone(),
        )?);
        let srv = start_replication(
            ServerConfig::loopback(0, REPL_TOKEN),
            None,
            Some(local.clone()),
        )?;
        let client = Arc::new(ReplicationClient::with_config(
            rep,
            ClientConfig::new(srv.address(), REPL_TOKEN),
        )?);
        targets.push(ReplicaTarget {
            replica: rep,
            pool: format!("{i:032x}"),
            node: format!("node-{i}"),
            zone: None,
            rack: Some(format!("rack-{i}")),
            backing_devices: vec![format!("nvme-{i}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        });
        stores.insert(rep, client);
        local_stores.push(local);
        servers.push(srv);
    }

    // Seal two 128 KiB segments (RS(2,1) -> 64 KiB shards) onto nodes 1..=3 (node 4 is spare).
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("scratch"))?;
    let exclude_spare = BTreeSet::from([id_replica(4)]);
    let seg1 = id_segment(1);
    let seg2 = id_segment(2);
    let seg1_data = pattern_bytes(128 * 1024, 0x10);
    let m1 = sealer.seal_bytes(
        &seg1_data,
        SealRequest {
            group: id_group(6),
            segment: seg1,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &exclude_spare,
            stores: &stores,
            manifests: repl_state.as_ref(),
        },
    )?;
    let m2 = sealer.seal_bytes(
        &pattern_bytes(128 * 1024, 0x20),
        SealRequest {
            group: id_group(6),
            segment: seg2,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &exclude_spare,
            stores: &stores,
            manifests: repl_state.as_ref(),
        },
    )?;
    assert_eq!(m1.shard_bytes, 64 * 1024);
    assert_eq!(m2.shard_bytes, 64 * 1024);

    // Verify RS(2,1) degraded read over real TCP with data shard 0's node unavailable!
    let mut degraded_stores = stores.clone();
    degraded_stores.remove(&m1.shards[0].replica);
    let (rs_recovered, rs_report) =
        ErasureReader::new(store.clone(), degraded_stores).read_segment_to_vec(&m1)?;
    assert_eq!(rs_recovered, seg1_data);
    assert!(rs_report.degraded);
    assert_eq!(rs_report.missing_shards, vec![0]);

    // --- Brake #1: Max Down-Node Ratio Circuit Breaker (2/4 = 50% > 33.34%) ---
    let clock = ManualClock::new(10_000);
    let healer = SelfHealer::new(
        store.clone(),
        ReconcilePolicy {
            grace_window_secs: 300,
            max_repair_bytes_per_sec: 64 * 1024, // 1 shard/sec
            max_unhealthy_node_bps: 3334,        // 33.34%
            max_stripes_per_sweep: 16,
            sweep_interval_ms: 0,
            verify_checksums_on_scrub: true,
        },
        clock.clone(),
    )?;

    let mut breaker_targets = targets.clone();
    breaker_targets[1].unhealthy = true;
    breaker_targets[2].unhealthy = true;
    let r1 = healer.sweep(
        repl_state.as_ref(),
        &ClusterSnapshot {
            targets: breaker_targets,
            stores: stores.clone(),
        },
    )?;
    assert_eq!(
        r1.brake_triggered,
        Some(BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes: 2,
            total_nodes: 4,
            limit_bps: 3334,
        })
    );
    assert_eq!(r1.stripes_scanned, 0);
    assert_eq!(r1.shards_repaired, 0);

    // --- Brake #2: Grace Window (1/4 = 25% <= 33.34% allowed, held for 300s) ---
    let mut grace_targets = targets.clone();
    grace_targets[2].unhealthy = true; // node-3 down
    let grace_snap = ClusterSnapshot {
        targets: grace_targets,
        stores: stores.clone(),
    };
    let r_grace0 = healer.sweep(repl_state.as_ref(), &grace_snap)?;
    assert_eq!(
        r_grace0.brake_triggered,
        Some(BrakeReason::GraceWindowPending)
    );
    assert_eq!(r_grace0.shards_repaired, 0);

    clock.advance_secs(299);
    let r_grace299 = healer.sweep(repl_state.as_ref(), &grace_snap)?;
    assert_eq!(
        r_grace299.brake_triggered,
        Some(BrakeReason::GraceWindowPending)
    );
    assert_eq!(r_grace299.shards_repaired, 0);

    // Advance past 300s -> grace window elapses, AND Brake #3 (64 KiB/s bandwidth throttle)
    // limits repair to 1 shard (seg1 = 64 KiB) before pausing seg2!
    clock.advance_secs(1);
    let r_bw1 = healer.sweep(repl_state.as_ref(), &grace_snap)?;
    assert_eq!(r_bw1.stripes_repaired, 1);
    assert_eq!(r_bw1.shards_repaired, 1);
    assert_eq!(r_bw1.bytes_repaired, 64 * 1024);
    assert_eq!(
        r_bw1.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // Immediate retry at same timestamp (0ms elapsed) -> still throttled (0 bytes repaired).
    let r_bw2 = healer.sweep(repl_state.as_ref(), &grace_snap)?;
    assert_eq!(r_bw2.bytes_repaired, 0);
    assert_eq!(
        r_bw2.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // Advance clock +1s -> token bucket refills 64 KiB and repairs seg2 onto spare node-4!
    clock.advance_secs(1);
    let r_bw3 = healer.sweep(repl_state.as_ref(), &grace_snap)?;
    assert_eq!(r_bw3.stripes_repaired, 1);
    assert_eq!(r_bw3.shards_repaired, 1);
    assert_eq!(r_bw3.bytes_repaired, 64 * 1024);
    assert!(r_bw3.brake_triggered.is_none());

    // Confirm both manifests moved their missing shard off node-3 onto spare node-4!
    for seg in [seg1, seg2] {
        let updated = repl_state.get_manifest(seg)?.unwrap();
        assert_eq!(updated.manifest_epoch, 2);
        assert!(updated.shards.iter().all(|s| s.replica != id_replica(3)));
        assert!(updated.shards.iter().any(|s| s.replica == id_replica(4)));
    }

    for srv in servers {
        srv.shutdown()?;
    }
    let _ = local_stores;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 5: Real mTLS 3-Node Daemon Cluster E2E + Untrusted Peer Rejection
// ---------------------------------------------------------------------------

#[test]
fn mtls_three_node_daemon_e2e_and_unauthorized_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let pki = generate_spiffe_mtls_pki(dir.path()).unwrap();

    let addrs = reserve_distinct_loopback_addrs(3);
    let (addr1, addr2, addr3) = (addrs[0], addrs[1], addrs[2]);

    let node1 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 1,
            role: ReplicationRole::Primary,
            term: 1,
            bind: addr1,
            writer_id: pki.csi_writer,
            peers: &[(2, addr2), (3, addr3)],
            tls_dir: Some(&pki.node_dirs[0]),
        },
    );
    let node2 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 2,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr2,
            writer_id: pki.csi_writer,
            peers: &[(1, addr1), (3, addr3)],
            tls_dir: Some(&pki.node_dirs[1]),
        },
    );
    let node3 = prepare_agent_node(
        dir.path(),
        AgentNodeSpec {
            idx: 3,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr3,
            writer_id: pki.csi_writer,
            peers: &[(1, addr1), (2, addr2)],
            tls_dir: Some(&pki.node_dirs[2]),
        },
    );

    let tls_admin = Some((
        pki.ca_pem.as_slice(),
        pki.admin_cert.as_slice(),
        pki.admin_key.as_slice(),
    ));
    let mut proc2 = spawn_agent(&node2.config_path);
    let mut proc3 = spawn_agent(&node3.config_path);
    wait_agent_ready(&mut proc2, addr2, tls_admin);
    wait_agent_ready(&mut proc3, addr3, tls_admin);
    let primary = AgentNode::start(node1.config.clone()).unwrap();

    // Tier 1 Block write over real mTLS quorum (verified by SPIFFE PeerRole::CsiNode + peer_writer_identity)!
    let access = Access {
        volume: VOLUME_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: pki.csi_writer,
        },
    };
    let client = BlockClient::with_tls(
        ClientConfig::new(addr1, REPL_TOKEN),
        &pki.ca_pem,
        &pki.csi_cert,
        &pki.csi_key,
    )
    .unwrap();
    let payload = pattern_bytes(8 * SECTOR_BYTES, 0x5c);
    client.write(access, 0, &payload).unwrap();
    client.flush(access).unwrap();

    // Tier 2 RS(2,1) seal over real mTLS!
    let seg_id = id_segment(0x7e);
    let seg_bytes = pattern_bytes(128 * 1024, 0x39);
    let manifest = primary
        .seal_segment_bytes(seg_id, &seg_bytes, Some(ErasureScheme::RS_2_1))
        .unwrap();
    assert_eq!(manifest.manifest_epoch, 1);

    // Reject client with valid mTLS cert but wrong Bearer token.
    let bad_token_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, "wrong-bearer-token-of-at-least-32-bytes"),
        &pki.ca_pem,
        &pki.agent_cert,
        &pki.agent_key,
    )
    .unwrap();
    assert!(matches!(
        bad_token_client.head_shard(
            ShardKey {
                segment: seg_id,
                shard_index: 0,
            },
            false,
        ),
        Err(Error::Unauthorized)
    ));

    // Reject client presenting an untrusted CA client certificate!
    let rogue_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, REPL_TOKEN),
        &pki.ca_pem,
        &pki.rogue_cert,
        &pki.rogue_key,
    )
    .unwrap();
    assert!(
        rogue_client
            .head_shard(
                ShardKey {
                    segment: seg_id,
                    shard_index: 0,
                },
                false,
            )
            .is_err(),
        "untrusted mTLS client certificate must be rejected fail-closed"
    );

    // Valid mTLS ReadFence round-trip on loopback.
    let probe_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, REPL_TOKEN),
        &pki.ca_pem,
        &pki.agent_cert,
        &pki.agent_key,
    )
    .unwrap();
    let valid_reply = probe_client
        .read_fence(ReadFenceRequest {
            group: id_group(1),
            term: AuthorityTerm(1),
            leader: id_replica(1),
            read_order: 1,
        })
        .unwrap();
    assert!(matches!(
        valid_reply,
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(1),
            ..
        }
    ));

    drop(client);
    primary.shutdown().unwrap();
    proc2.terminate_and_wait();
    proc3.terminate_and_wait();

    // Confirm exact mTLS-replicated Block parity on all 3 drained nodes!
    for image in [&node1.image, &node2.image, &node3.image] {
        let offline =
            pool::OfflinePool::open(std::slice::from_ref(image), None, small_limits()).unwrap();
        let blk = offline.block_owner(ShardId(1));
        let mut actual = vec![0u8; 8 * SECTOR_BYTES];
        blk.read(access, 0, &mut actual).unwrap();
        assert_eq!(actual, payload);
    }
    let _ = (&node1.root, &node2.catchup, &node3.shards);
}

fn scrape_metrics(addr: SocketAddr) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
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
    (status, body)
}

#[test]
fn tier2_auto_seal_orphan_gc_real_tcp_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Verify GAMJA_EC_* environment variable overrides and fail-closed validation bounds.
    let probe_img = dir.path().join("env-probe.img");
    create_pool_image(&probe_img).unwrap();
    let env_cfg = AgentConfig::from_env_with(|k| match k {
        "GAMJA_NODE_ID" => Some("agent-ec-env".into()),
        "GAMJA_DEVICES" => Some(probe_img.to_string_lossy().into_owned()),
        "GAMJA_AGENT_TOKEN" => Some(REPL_TOKEN.to_owned()),
        "GAMJA_EC_AUTO_SEAL_ENABLED" => Some("true".into()),
        "GAMJA_EC_AUTO_SEAL_INTERVAL_SECS" => Some("45".into()),
        "GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S" => Some("32".into()),
        "GAMJA_EC_ORPHAN_GRACE_SECS" => Some("180".into()),
        "GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS" => Some("90".into()),
        _ => None,
    })
    .unwrap();
    assert!(env_cfg.ec.auto_seal_enabled);
    assert_eq!(env_cfg.ec.auto_seal_interval_secs, 45);
    assert_eq!(env_cfg.ec.auto_seal_bandwidth_mib_s, 32);
    assert_eq!(env_cfg.ec.orphan_grace_secs, 180);
    assert_eq!(env_cfg.ec.orphan_scrub_interval_secs, 90);
    assert!(
        AgentConfig::from_env_with(|k| match k {
            "GAMJA_DEVICES" => Some(probe_img.to_string_lossy().into_owned()),
            "GAMJA_AGENT_TOKEN" => Some(REPL_TOKEN.to_owned()),
            "GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S" => Some("0".into()),
            _ => None,
        })
        .is_err()
    );

    // 2. Single-node cluster with auto-sealing enabled skips cleanly with ZERO errors!
    let single_addr = reserve_distinct_loopback_addrs(1)[0];
    let mut single_fix = prepare_agent_node_with_capacity(
        dir.path(),
        AgentNodeSpec {
            idx: 9,
            role: ReplicationRole::Primary,
            term: 1,
            bind: single_addr,
            writer_id: WRITER_ID,
            peers: &[],
            tls_dir: None,
        },
        320 << 20,
    );
    single_fix.config.buckets_enabled = true;
    single_fix.config.buckets = BTreeMap::from([("solo".into(), 10)]);
    single_fix.config.storage.small_object_threshold_bytes = 0;
    single_fix.config.ec = EcSettings {
        auto_seal_enabled: true,
        auto_seal_interval_secs: 0,
        auto_seal_bandwidth_mib_s: 64,
        orphan_grace_secs: 1,
        orphan_scrub_interval_secs: 0,
    };
    let single_node = AgentNode::start(single_fix.config.clone()).unwrap();
    let solo_obj =
        ObjectClient::with_config(ClientConfig::new(single_node.rpc_addr(), REPL_TOKEN), 1)
            .unwrap()
            .with_scope("user")
            .unwrap();
    solo_obj
        .put_object_bytes(
            DatasetId(10),
            "solo.bin",
            &pattern_bytes(96 * 1024, 0x2a),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let solo_rt = single_node.pool_runtime().unwrap();
    while solo_rt
        .checkpoint(solo_rt.checkpoint_batch_limit())
        .unwrap()
        != 0
    {}
    drop(solo_rt);
    single_node
        .raw_store()
        .unwrap()
        .seal_active_data_segments()
        .unwrap();
    let solo_rep = single_node.trigger_auto_seal().unwrap();
    assert_eq!(solo_rep.segments_sealed, 0);
    assert_eq!(solo_rep.errors, 0);
    assert!(solo_rep.skipped_insufficient_domains >= 1);
    let solo_stats = single_node.auto_seal_stats().unwrap();
    assert_eq!(solo_stats.errors_total, 0);
    assert!(solo_stats.skipped_insufficient_domains_total >= 1);
    single_node.shutdown().unwrap();

    // 3. Real 4-node TCP :7000 cluster (Primary + 2 Quorum Followers + 1 Spare Shard Follower)
    //    with :9090 Prometheus metrics enabled on Primary and 1s orphan grace window.
    let addrs = reserve_distinct_loopback_addrs(4);
    let (addr1, addr2, addr3, addr4) = (addrs[0], addrs[1], addrs[2], addrs[3]);

    let ec_cfg = EcSettings {
        auto_seal_enabled: true,
        auto_seal_interval_secs: 60,
        auto_seal_bandwidth_mib_s: 64,
        orphan_grace_secs: 1,
        orphan_scrub_interval_secs: 60,
    };

    let mut n1 = prepare_agent_node_with_capacity(
        dir.path(),
        AgentNodeSpec {
            idx: 1,
            role: ReplicationRole::Primary,
            term: 1,
            bind: addr1,
            writer_id: WRITER_ID,
            peers: &[(2, addr2), (3, addr3), (4, addr4)],
            tls_dir: None,
        },
        320 << 20,
    );
    // Mark node-4 as a non-quorum Tier 2 spare peer so quorum stays r=3 / q=2 while EC has 4 domains.
    n1.config.replication.as_mut().unwrap().peers[2].quorum = false;
    n1.config.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    n1.config.buckets_enabled = true;
    n1.config.buckets = BTreeMap::from([("archive".into(), 10)]);
    n1.config.storage.small_object_threshold_bytes = 0;
    n1.config.ec = ec_cfg;

    let mut n2 = prepare_agent_node_with_capacity(
        dir.path(),
        AgentNodeSpec {
            idx: 2,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr2,
            writer_id: WRITER_ID,
            peers: &[(1, addr1), (3, addr3)],
            tls_dir: None,
        },
        320 << 20,
    );
    n2.config.ec = ec_cfg;

    let mut n3 = prepare_agent_node_with_capacity(
        dir.path(),
        AgentNodeSpec {
            idx: 3,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr3,
            writer_id: WRITER_ID,
            peers: &[(1, addr1), (2, addr2)],
            tls_dir: None,
        },
        320 << 20,
    );
    n3.config.ec = ec_cfg;

    let mut n4 = prepare_agent_node_with_capacity(
        dir.path(),
        AgentNodeSpec {
            idx: 4,
            role: ReplicationRole::Follower,
            term: 1,
            bind: addr4,
            writer_id: WRITER_ID,
            peers: &[(1, addr1)],
            tls_dir: None,
        },
        320 << 20,
    );
    n4.config.ec = ec_cfg;

    let mut node2 = Some(AgentNode::start(n2.config.clone()).unwrap());
    let mut node3 = Some(AgentNode::start(n3.config.clone()).unwrap());
    let mut node4 = Some(AgentNode::start(n4.config.clone()).unwrap());
    let primary = AgentNode::start(n1.config.clone()).unwrap();
    let metrics_addr = primary.metrics_addr().expect("metrics listener");

    // Write real object payload over :7000, settle checkpoint into data segment, and seal active data segments.
    let obj_client = ObjectClient::with_config(ClientConfig::new(addr1, REPL_TOKEN), 1)
        .unwrap()
        .with_scope("user")
        .unwrap();
    obj_client
        .put_object_bytes(
            DatasetId(10),
            "tier2-auto.bin",
            &pattern_bytes(160 * 1024 + 23, 0x6d),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let rt1 = primary.pool_runtime().unwrap();
    while rt1.checkpoint(rt1.checkpoint_batch_limit()).unwrap() != 0 {}
    drop(rt1);
    let store1 = primary.raw_store().unwrap();
    store1.seal_active_data_segments().unwrap();

    // Capture expected closed segment bytes before sealing.
    let snap = store1.snapshot().unwrap();
    let closed_refs = snap
        .allocated_closed_segments(snap.generation().saturating_add(1))
        .unwrap();
    assert!(!closed_refs.is_empty());
    let target_seg_ref = closed_refs[0];
    let target_seg_id = segment_id_for_ref(id_group(1), target_seg_ref);
    let expected_seg_bytes = read_closed_segment_bytes(&snap, target_seg_ref).unwrap();
    drop(snap);

    // Trigger dry_run then real `/v1/agent/admin` `seal_segment` RPC over TCP :7000!
    let admin = AgentClient::with_config(ClientConfig::new(addr1, REPL_TOKEN)).unwrap();
    let dry = admin
        .seal_segment(SealSegmentRequest {
            segment: Some(target_seg_id),
            scheme: None,
            dry_run: true,
        })
        .unwrap();
    assert_eq!(dry.segments_sealed, 0);
    assert!(dry.detail.contains("dry_run ok"));

    let sealed_rpc = admin
        .seal_segment(SealSegmentRequest {
            segment: Some(target_seg_id),
            scheme: None,
            dry_run: false,
        })
        .unwrap();
    assert_eq!(sealed_rpc.segments_sealed, 1);
    assert_eq!(sealed_rpc.bytes_sealed, expected_seg_bytes.len() as u64);

    // Idempotent second seal RPC skips the already-committed segment cleanly!
    let second_rpc = admin
        .seal_segment(SealSegmentRequest {
            segment: Some(target_seg_id),
            scheme: None,
            dry_run: false,
        })
        .unwrap();
    assert_eq!(second_rpc.segments_sealed, 0);

    // Verify committed StripeManifest exists on Primary AND Quorum Followers, and reads back
    // byte-for-byte via ErasureReader over real TCP ReplicationClients!
    let manifest_v1 = primary
        .pool_runtime()
        .unwrap()
        .get_stripe_manifest(target_seg_id)
        .unwrap()
        .expect("auto-sealed StripeManifest committed on primary");
    assert_eq!(manifest_v1.manifest_epoch, 1);
    assert_eq!(
        node2
            .as_ref()
            .unwrap()
            .pool_runtime()
            .unwrap()
            .get_stripe_manifest(target_seg_id)
            .unwrap(),
        Some(manifest_v1.clone())
    );

    let build_tcp_stores = || -> BTreeMap<ReplicaId, Arc<dyn ShardStore>> {
        let mut map: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for (idx, addr) in [(1u8, addr1), (2, addr2), (3, addr3), (4, addr4)] {
            let mut cfg = ClientConfig::new(addr, REPL_TOKEN);
            cfg.timeout = Duration::from_secs(3);
            map.insert(
                id_replica(idx),
                Arc::new(ReplicationClient::with_config(id_replica(idx), cfg).unwrap()),
            );
        }
        map
    };
    let (read_back, read_rep) = ErasureReader::new(store1.clone(), build_tcp_stores())
        .read_segment_to_vec(&manifest_v1)
        .unwrap();
    assert_eq!(read_back, expected_seg_bytes);
    assert!(!read_rep.degraded);

    // 4. Relocate one remote shard over real TCP via SelfHealer -> verify grace window protects
    //    obsolete shard before 1s elapses, then DeleteShard RPC cleans it up after 1s!
    let victim_placement = manifest_v1
        .shards
        .iter()
        .find(|p| p.replica != id_replica(1))
        .expect("RS(2,1) places at least 2 shards on remote peers")
        .clone();
    let victim_key = ShardKey {
        segment: target_seg_id,
        shard_index: victim_placement.shard_index,
    };

    // Plant an unreferenced local orphan shard on Primary BEFORE our single 1.1s sleep so both
    // the remote grace-window DeleteShard AND local reverse-scrub mature together!
    let local_orphan_key = ShardKey {
        segment: id_segment(0xfe),
        shard_index: 0,
    };
    let local_orphan_bytes = pattern_bytes(64 * 1024, 0xaa);
    primary
        .local_shards()
        .unwrap()
        .put_shard(
            ShardMeta {
                key: local_orphan_key,
                len: local_orphan_bytes.len() as u64,
                digest: ShardDigest::from_bytes(&local_orphan_bytes),
                manifest_epoch: 1,
            },
            &mut std::io::Cursor::new(&local_orphan_bytes),
        )
        .unwrap();

    // Stop the victim peer temporarily so SelfHealer relocates its shard onto the 4th spare!
    let victim_idx = victim_placement.replica.0[15];
    match victim_idx {
        2 => node2.take().unwrap().shutdown().unwrap(),
        3 => node3.take().unwrap().shutdown().unwrap(),
        4 => node4.take().unwrap().shutdown().unwrap(),
        other => panic!("unexpected victim replica {other}"),
    }

    let heal = admin.trigger_reconcile().unwrap();
    assert_eq!(heal.shards_repaired, 1);
    let manifest_v2 = primary
        .pool_runtime()
        .unwrap()
        .get_stripe_manifest(target_seg_id)
        .unwrap()
        .unwrap();
    assert_eq!(manifest_v2.manifest_epoch, 2);
    assert_ne!(
        manifest_v2.shards[usize::from(victim_placement.shard_index)].replica,
        victim_placement.replica
    );

    // Bring victim peer back online on the exact same port!
    match victim_idx {
        2 => node2 = Some(AgentNode::start(n2.config.clone()).unwrap()),
        3 => node3 = Some(AgentNode::start(n3.config.clone()).unwrap()),
        4 => node4 = Some(AgentNode::start(n4.config.clone()).unwrap()),
        _ => unreachable!(),
    }

    // Immediately (within 1s grace window): pending_deletes == 1 AND old shard still survives!
    let (code_before, prom_before) = scrape_metrics(metrics_addr);
    assert_eq!(code_before, 200);
    assert!(
        prom_before.contains("gamja_ec_orphan_pending_deletes 1"),
        "expected pending delete gauge = 1 before grace expiry:\n{prom_before}"
    );
    let victim_local = match victim_idx {
        2 => node2.as_ref().unwrap().local_shards().unwrap(),
        3 => node3.as_ref().unwrap().local_shards().unwrap(),
        4 => node4.as_ref().unwrap().local_shards().unwrap(),
        _ => unreachable!(),
    };
    assert!(
        victim_local.head_shard(victim_key, true).is_ok(),
        "obsolete shard must survive on victim peer until grace window elapses"
    );

    // Sleep just past the 1s grace window, then run orphan GC sweep over real TCP :7000!
    thread::sleep(Duration::from_millis(1_150));
    let gc_tick = primary.trigger_orphan_gc().unwrap();
    let sweep = gc_tick.pending_sweep.expect("primary runs pending sweep");
    assert_eq!(sweep.deleted, 1);
    assert_eq!(sweep.retryable_failures, 0);
    assert_eq!(gc_tick.reverse_scrub.deleted_orphans, 1);

    // Confirm real TCP DeleteShard removed the obsolete shard on victim AND reverse-scrub removed
    // the local orphan on primary!
    assert!(matches!(
        victim_local.head_shard(victim_key, false),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        primary
            .local_shards()
            .unwrap()
            .head_shard(local_orphan_key, false),
        Err(Error::NotFound)
    ));

    // Confirm new epoch 2 stripe still reads back exact closed segment bytes!
    let (read_v2, rep_v2) = ErasureReader::new(store1.clone(), build_tcp_stores())
        .read_segment_to_vec(&manifest_v2)
        .unwrap();
    assert_eq!(read_v2, expected_seg_bytes);
    assert!(!rep_v2.degraded);

    // 5. Scrape `:9090/metrics` and assert all 5 Slice 6B Prometheus series!
    let (code_after, prom_after) = scrape_metrics(metrics_addr);
    assert_eq!(code_after, 200);
    let expected_auto_bytes = expected_seg_bytes.len() as u64;
    let expected_reclaimed = manifest_v1.shard_bytes + local_orphan_bytes.len() as u64;
    for series in [
        "gamja_ec_auto_sealed_segments_total 1",
        &format!("gamja_ec_auto_sealed_bytes_total {expected_auto_bytes}"),
        "gamja_ec_orphan_pending_deletes 0",
        "gamja_ec_orphan_deleted_total 2",
        &format!("gamja_ec_orphan_reclaimed_bytes_total {expected_reclaimed}"),
    ] {
        assert!(
            prom_after.contains(series),
            "missing expected Prometheus series `{series}` in /metrics:\n{prom_after}"
        );
    }

    // 6. Cleanly shut down all 4 agents (verifying gamja-ec-auto-seal & gamja-orphan-gc join cleanly).
    drop(store1);
    primary.shutdown().unwrap();
    if let Some(n) = node2.take() {
        n.shutdown().unwrap();
    }
    if let Some(n) = node3.take() {
        n.shutdown().unwrap();
    }
    if let Some(n) = node4.take() {
        n.shutdown().unwrap();
    }
}
