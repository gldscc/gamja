//! Real multi-node TCP/mTLS end-to-end, fault-injection, SIGKILL catch-up,
//! Tier 2 `RS(2,1)` / `LRC(12,2,2)`, `SelfHealer` safety-brake, and CLI tests
//! for Gamja's 2-Tier Asymmetric Replication Protocol.

use contracts::{
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, BrakeReason, ErasureScheme, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReconcilePolicy, ReplicaGroupId, ReplicaId, SegmentId, ShardKey, ShardMeta, ShardStore,
        StripeState,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::replication::{QuorumPlanRequest, ReplicaTarget, StripePlanRequest};
use pool::{
    Pool,
    approval::{Owner, Runtime},
    replication::{
        CatchupLog, Clock, ClusterSnapshot, ErasureReader, LocalShardStore, ManifestStore,
        QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState, ReplicaApplier, SealRequest,
        SegmentSealer, SelfHealer,
    },
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    BlockClient, ClientConfig, ReplicationClient, ServerConfig, ServerHandle, start_replication,
};
use volume::Limits;

const REPL_TOKEN: &str = "gamja-asymmetric-replication-test-token-32b";
const BLOCK_TOKEN: &str = "0123456789abcdef0123456789abcdef";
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
                eprintln!("child daemon stderr:\n{stderr}");
            }
        }
    }
}

fn gamja_cmd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(args)
        .output()
        .unwrap()
}

fn gamja_ok(args: &[&str]) -> Output {
    let output = gamja_cmd(args);
    assert!(
        output.status.success(),
        "gamja {args:?} failed ({}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn spawn_daemon(config: &Path) -> ProcessGuard {
    ProcessGuard(
        Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "serve"])
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

fn control_json(socket: &Path, args: &[&str]) -> std::result::Result<Value, String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
    cmd.args(["native", "control"]).arg(socket).args(args);
    let output = cmd.output().unwrap();
    if !output.status.success() {
        return Err(format!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| error.to_string())
}

fn wait_ready(owner: &mut ProcessGuard, socket: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = owner.0.try_wait().unwrap() {
            let stderr = owner.drain_stderr();
            panic!("daemon exited early with {status}:\n{stderr}");
        }
        if let Ok(reply) = control_json(socket, &["status"])
            && reply["ok"] == true
            && reply["phase"] == "serving"
        {
            return reply;
        }
        assert!(Instant::now() < deadline, "daemon did not become ready");
        thread::sleep(Duration::from_millis(25));
    }
}

fn drain_daemon(owner: &mut ProcessGuard, socket: &Path) {
    let reply = control_json(socket, &["drain"]).unwrap();
    assert_eq!(reply["ok"], true, "drain failed: {reply}");
    assert_eq!(reply["phase"], "drained");
    let status = owner.0.wait().unwrap();
    assert!(status.success(), "daemon did not exit cleanly: {status}");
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

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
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
            small_limits(),
            true,
        ) {
            Ok(Owner::Shared(runtime)) => return Ok(runtime),
            Ok(Owner::Direct(_)) => panic!("expected regular image to open as Owner::Shared"),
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

fn generate_mtls_certs(dir: &Path, prefix: &str) -> Result<()> {
    let openssl = |args: &[&str]| -> Result<()> {
        let output = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(Error::Conflict(format!(
                "openssl test fixture failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    };
    let ca_key = format!("{prefix}-ca.key");
    let ca_crt = format!("{prefix}-ca.crt");
    let peer_key = format!("{prefix}-peer.key");
    let peer_csr = format!("{prefix}-peer.csr");
    let peer_crt = format!("{prefix}-peer.crt");
    let ext_file = format!("{prefix}-ext.cnf");
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        &ca_key,
        "-out",
        &ca_crt,
        "-days",
        "1",
        "-subj",
        &format!("/CN=Gamja {prefix} CA"),
    ])?;
    fs::write(
        dir.join(&ext_file),
        "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1\n",
    )?;
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        &peer_key,
        "-out",
        &peer_csr,
        "-subj",
        &format!("/CN={prefix}-peer"),
    ])?;
    openssl(&[
        "x509",
        "-req",
        "-in",
        &peer_csr,
        "-CA",
        &ca_crt,
        "-CAkey",
        &ca_key,
        "-CAcreateserial",
        "-out",
        &peer_crt,
        "-days",
        "1",
        "-extfile",
        &ext_file,
    ])?;
    Ok(())
}

struct NodePaths {
    root: PathBuf,
    image: PathBuf,
    config: PathBuf,
    socket: PathBuf,
    shards: PathBuf,
    catchup: PathBuf,
}

struct DaemonNodeSpec<'a> {
    idx: usize,
    role: &'a str,
    term: u64,
    bind: SocketAddr,
    block_bind: Option<SocketAddr>,
    peers: &'a [(usize, SocketAddr)],
    tls_dir: Option<&'a Path>,
}

fn prepare_daemon_node(base: &Path, spec: DaemonNodeSpec<'_>) -> NodePaths {
    let DaemonNodeSpec {
        idx,
        role,
        term,
        bind,
        block_bind,
        peers,
        tls_dir,
    } = spec;
    let root = base.join(format!("node-{idx}"));
    fs::create_dir_all(&root).unwrap();
    let image = root.join("pool.img");
    // Initialize identical Block volume + writer attachment across all 3 replicas.
    {
        let pool = Pool::create_image(&image, 64 << 20, small_limits()).unwrap();
        let blk = pool.block_owner(ShardId(1));
        blk.create(VOLUME_ID, OwnerEpoch(1), (32 * SECTOR_BYTES) as u64)
            .unwrap();
        blk.grant(
            VOLUME_ID,
            OwnerEpoch(1),
            Attachment {
                generation: 1,
                writer: WRITER_ID,
            },
        )
        .unwrap();
    }

    let repl_token = root.join("repl.token");
    fs::write(&repl_token, REPL_TOKEN).unwrap();
    let block_token = root.join("block.token");
    fs::write(&block_token, BLOCK_TOKEN).unwrap();

    let socket = root.join("run/native.sock");
    let shards = root.join("shards");
    let catchup = root.join("catchup");
    let config = root.join("native.toml");

    let mut toml = r#"devices = ["pool.img"]
control_socket = "run/native.sock"
drain_timeout_seconds = 15
max_blocking_workers = 4

[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true

[console]
enabled = false
"#
    .to_string();

    if let Some(block_addr) = block_bind {
        toml.push_str(&format!(
            r#"
[block]
bind = "{block_addr}"
token_file = "block.token"
shard = 1
[block.security]
mode = "loopback"
writer = "{WRITER_HEX}"
"#
        ));
    }

    toml.push_str(&format!(
        r#"
[replication]
replica_id = "{replica}"
group_id = "{group}"
node = "node-{idx}"
rack = "rack-{idx}"
role = "{role}"
term = {term}
bind = "{bind}"
token_file = "repl.token"
shard_directory = "shards"
catchup_directory = "catchup"
rpc_timeout_ms = 2500

[replication.erasure]
kind = "rs"
data_shards = 2
parity_shards = 1

[replication.reconcile]
grace_window_secs = 0
sweep_interval_ms = 0
verify_checksums_on_scrub = true
"#,
        replica = id_replica(idx as u8),
        group = id_group(1),
    ));

    if let Some(certs) = tls_dir {
        toml.push_str(&format!(
            r#"
[replication.tls]
ca_file = {:?}
certificate_file = {:?}
key_file = {:?}
"#,
            path_str(&certs.join("trusted-ca.crt")),
            path_str(&certs.join("trusted-peer.crt")),
            path_str(&certs.join("trusted-peer.key")),
        ));
    }

    for &(peer_idx, peer_addr) in peers {
        toml.push_str(&format!(
            r#"
[[replication.peers]]
replica_id = "{peer_replica}"
node = "node-{peer_idx}"
rack = "rack-{peer_idx}"
address = "{peer_addr}"
"#,
            peer_replica = id_replica(peer_idx as u8),
        ));
    }

    fs::write(&config, toml).unwrap();
    NodePaths {
        root,
        image,
        config,
        socket,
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
// Test 1a: Real 3-Node Daemon Cluster — Tier 1 Quorum, 1-Down OK, Real SIGKILL
//          + FetchLog Catch-Up Parity, Tier 2 RS(2,1) Seal + Bit-Rot Heal, CLI
// ---------------------------------------------------------------------------

#[test]
fn three_node_daemon_tier1_quorum_sigkill_catchup_rs_bitrot_heal_and_cli() {
    let dir = tempfile::tempdir().unwrap();
    let addrs = reserve_distinct_loopback_addrs(4);
    let (addr1, addr2, addr3, block_addr) = (addrs[0], addrs[1], addrs[2], addrs[3]);

    let node1 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 1,
            role: "primary",
            term: 1,
            bind: addr1,
            block_bind: Some(block_addr),
            peers: &[(2, addr2), (3, addr3)],
            tls_dir: None,
        },
    );
    let node2 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 2,
            role: "follower",
            term: 1,
            bind: addr2,
            block_bind: None,
            peers: &[(1, addr1), (3, addr3)],
            tls_dir: None,
        },
    );
    let node3 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 3,
            role: "follower",
            term: 1,
            bind: addr3,
            block_bind: None,
            peers: &[(1, addr1), (2, addr2)],
            tls_dir: None,
        },
    );

    let mut proc2 = spawn_daemon(&node2.config);
    let mut proc3 = spawn_daemon(&node3.config);
    let mut proc1 = spawn_daemon(&node1.config);

    let ready1 = wait_ready(&mut proc1, &node1.socket);
    let _ready2 = wait_ready(&mut proc2, &node2.socket);
    let _ready3 = wait_ready(&mut proc3, &node3.socket);
    assert_eq!(
        ready1["replication_rpc"].as_str().unwrap(),
        addr1.to_string()
    );

    let status1 = control_json(&node1.socket, &["replication-status"]).unwrap();
    assert_eq!(status1["ok"], true);
    assert_eq!(status1["replication"]["role"], "primary");
    assert_eq!(status1["replication"]["term"], 1);
    assert_eq!(status1["replication"]["fenced"], false);
    assert_eq!(status1["replication"]["peers"].as_array().unwrap().len(), 2);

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
    let client = BlockClient::with_config(ClientConfig::new(block_addr, BLOCK_TOKEN)).unwrap();
    let payload_a = pattern_bytes(8 * SECTOR_BYTES, 0x11);
    client.write(access, 0, &payload_a).unwrap();
    client.flush(access).unwrap();

    let after_a = control_json(&node1.socket, &["replication-status"]).unwrap();
    let order_a = after_a["replication"]["committed_order"].as_u64().unwrap();
    assert!(order_a >= 1, "expected committed_order >= 1, got {order_a}");

    // Real-process SIGKILL on Follower 3 (1-of-3 down -> Primary still commits with 2/3 quorum!).
    proc3.kill_and_wait();

    let payload_b = pattern_bytes(8 * SECTOR_BYTES, 0x42);
    client
        .write(access, (8 * SECTOR_BYTES) as u64, &payload_b)
        .unwrap();
    client.flush(access).unwrap();

    let after_b = control_json(&node1.socket, &["replication-status"]).unwrap();
    let order_b = after_b["replication"]["committed_order"].as_u64().unwrap();
    assert!(
        order_b > order_a,
        "1-down quorum write must advance committed_order"
    );

    // Restart SIGKILLed Follower 3 -> must catch up automatically via FetchLog on startup!
    let mut proc3 = spawn_daemon(&node3.config);
    wait_ready(&mut proc3, &node3.socket);

    let status3 = control_json(&node3.socket, &["replication-status"]).unwrap();
    assert_eq!(
        status3["replication"]["applied_order"].as_u64().unwrap(),
        order_b,
        "restarted follower must catch up to primary committed_order via FetchLog"
    );

    // Tier 2 RS(2,1) seal across all 3 live daemons via control socket CLI!
    let seg_id = id_segment(0x2a);
    let seg_path = dir.path().join("immutable-seg.bin");
    let seg_bytes = pattern_bytes(192 * 1024, 0x73);
    fs::write(&seg_path, &seg_bytes).unwrap();

    let seal_reply = control_json(
        &node1.socket,
        &["seal-segment", &seg_id.to_hex(), path_str(&seg_path)],
    )
    .unwrap();
    assert_eq!(seal_reply["ok"], true, "seal failed: {seal_reply}");
    assert_eq!(seal_reply["stripe_manifest"]["manifest_epoch"], 1);
    assert_eq!(seal_reply["stripe_manifest"]["hot_local_released"], true);
    assert_eq!(
        seal_reply["stripe_manifest"]["shards"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Inject on-disk BLAKE3 bit-rot in Follower 2's shard and trigger reconcile on Primary!
    let victim_shard = find_first_shard_file(&node2.shards)
        .expect("follower 2 must store one RS(2,1) shard after seal");
    flip_shard_payload_byte(&victim_shard);

    let heal_reply = control_json(&node1.socket, &["reconcile"]).unwrap();
    assert_eq!(heal_reply["ok"], true, "reconcile failed: {heal_reply}");
    assert_eq!(heal_reply["reconcile"]["stripes_scanned"], 1);
    assert_eq!(heal_reply["reconcile"]["stripes_degraded"], 1);
    assert_eq!(heal_reply["reconcile"]["stripes_repaired"], 1);
    assert_eq!(heal_reply["reconcile"]["corrupt_shards_healed"], 1);
    assert_eq!(heal_reply["reconcile"]["shards_repaired"], 1);
    assert!(heal_reply["reconcile"]["brake_triggered"].is_null());

    // Second reconcile must see a completely healthy stripe.
    let healthy_reply = control_json(&node1.socket, &["reconcile"]).unwrap();
    assert_eq!(healthy_reply["reconcile"]["stripes_healthy"], 1);
    assert_eq!(healthy_reply["reconcile"]["stripes_degraded"], 0);
    assert_eq!(healthy_reply["reconcile"]["shards_repaired"], 0);

    // Verify Followers reject reconcile fail-closed (single-writer Tier 1 manifest authority).
    assert!(control_json(&node2.socket, &["reconcile"]).is_err());

    // Cleanly drain Primary first, then Followers -> zero lingering Arcs, clean exit 0!
    drop(client);
    drain_daemon(&mut proc1, &node1.socket);
    drain_daemon(&mut proc2, &node2.socket);
    drain_daemon(&mut proc3, &node3.socket);

    // Verify exact byte-for-byte Block parity across ALL 3 drained Pools (including SIGKILLed node3!).
    let mut expected = payload_a;
    expected.extend_from_slice(&payload_b);
    for image in [&node1.image, &node2.image, &node3.image] {
        let offline = pool::OfflinePool::open(std::slice::from_ref(image), small_limits()).unwrap();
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

    // Verify offline CLI `inspect-stripes` on Primary and SIGKILL-restarted Follower 3!
    for cfg in [&node1.config, &node3.config] {
        let out = gamja_ok(&["native", "inspect-stripes", path_str(cfg)]);
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["stripe_count"], 1);
        assert_eq!(parsed["local_shards"], 1);
        assert_eq!(parsed["stripes"][0]["manifest_epoch"], 2);
        assert_eq!(parsed["stripes"][0]["state"], "sealed");
    }

    // Verify CLI `plan-quorum` and `plan-stripe`.
    let targets: Vec<ReplicaTarget> = (1..=4u8)
        .map(|i| ReplicaTarget {
            replica: id_replica(i),
            pool: format!("{i:032x}"),
            node: format!("node-{i}"),
            rack: Some(format!("rack-{i}")),
            backing_devices: vec![format!("nvme-{i}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        })
        .collect();
    let quorum_inv = dir.path().join("quorum-inv.json");
    fs::write(
        &quorum_inv,
        serde_json::to_vec(&QuorumPlanRequest {
            group: id_group(9),
            replica_count: 3,
            required_bytes: 1 << 20,
            targets: targets.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    let quorum_out = gamja_ok(&["native", "plan-quorum", path_str(&quorum_inv)]);
    let quorum_plan: Value = serde_json::from_slice(&quorum_out.stdout).unwrap();
    assert_eq!(quorum_plan["quorum_size"], 2);
    assert_eq!(quorum_plan["members"].as_array().unwrap().len(), 3);

    let stripe_inv = dir.path().join("stripe-inv.json");
    fs::write(
        &stripe_inv,
        serde_json::to_vec(&StripePlanRequest {
            segment: id_segment(9),
            scheme: ErasureScheme::RS_2_1,
            segment_bytes: 192 * 1024,
            targets,
            exclude_replicas: BTreeSet::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let stripe_out = gamja_ok(&["native", "plan-stripe", path_str(&stripe_inv)]);
    let stripe_plan: Value = serde_json::from_slice(&stripe_out.stdout).unwrap();
    assert_eq!(stripe_plan["placements"].as_array().unwrap().len(), 3);
    assert_eq!(stripe_plan["shard_bytes"], 96 * 1024);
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
            rack: Some(format!("rack-{}", (i - 1) % 4)),
            backing_devices: vec![format!("nvme-{i:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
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
            rack: Some(format!("rack-{i}")),
            backing_devices: vec![format!("nvme-{i}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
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
    let certs_dir = dir.path().join("certs");
    fs::create_dir_all(&certs_dir).unwrap();
    generate_mtls_certs(&certs_dir, "trusted").unwrap();
    generate_mtls_certs(&certs_dir, "untrusted").unwrap();

    let addrs = reserve_distinct_loopback_addrs(4);
    let (addr1, addr2, addr3, block_addr) = (addrs[0], addrs[1], addrs[2], addrs[3]);

    let node1 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 1,
            role: "primary",
            term: 1,
            bind: addr1,
            block_bind: Some(block_addr),
            peers: &[(2, addr2), (3, addr3)],
            tls_dir: Some(&certs_dir),
        },
    );
    let node2 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 2,
            role: "follower",
            term: 1,
            bind: addr2,
            block_bind: None,
            peers: &[(1, addr1), (3, addr3)],
            tls_dir: Some(&certs_dir),
        },
    );
    let node3 = prepare_daemon_node(
        dir.path(),
        DaemonNodeSpec {
            idx: 3,
            role: "follower",
            term: 1,
            bind: addr3,
            block_bind: None,
            peers: &[(1, addr1), (2, addr2)],
            tls_dir: Some(&certs_dir),
        },
    );

    let mut proc2 = spawn_daemon(&node2.config);
    let mut proc3 = spawn_daemon(&node3.config);
    let mut proc1 = spawn_daemon(&node1.config);

    wait_ready(&mut proc1, &node1.socket);
    wait_ready(&mut proc2, &node2.socket);
    wait_ready(&mut proc3, &node3.socket);

    // Tier 1 Block write over real mTLS quorum!
    let access = Access {
        volume: VOLUME_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: WRITER_ID,
        },
    };
    let client = BlockClient::with_config(ClientConfig::new(block_addr, BLOCK_TOKEN)).unwrap();
    let payload = pattern_bytes(8 * SECTOR_BYTES, 0x5c);
    client.write(access, 0, &payload).unwrap();
    client.flush(access).unwrap();

    // Tier 2 RS(2,1) seal over real mTLS!
    let seg_id = id_segment(0x7e);
    let seg_path = dir.path().join("mtls-seg.bin");
    fs::write(&seg_path, pattern_bytes(128 * 1024, 0x39)).unwrap();
    let seal = control_json(
        &node1.socket,
        &["seal-segment", &seg_id.to_hex(), path_str(&seg_path)],
    )
    .unwrap();
    assert_eq!(seal["ok"], true);
    assert_eq!(seal["stripe_manifest"]["manifest_epoch"], 1);

    // Reject client with valid mTLS cert but wrong Bearer token.
    let trusted_ca = fs::read(certs_dir.join("trusted-ca.crt")).unwrap();
    let trusted_crt = fs::read(certs_dir.join("trusted-peer.crt")).unwrap();
    let trusted_key = fs::read(certs_dir.join("trusted-peer.key")).unwrap();
    let bad_token_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, "wrong-bearer-token-of-at-least-32-bytes"),
        &trusted_ca,
        &trusted_crt,
        &trusted_key,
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
    let untrusted_crt = fs::read(certs_dir.join("untrusted-peer.crt")).unwrap();
    let untrusted_key = fs::read(certs_dir.join("untrusted-peer.key")).unwrap();
    let rogue_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, REPL_TOKEN),
        &trusted_ca,
        &untrusted_crt,
        &untrusted_key,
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

    // Also verify start_replication_tls directly with verified mTLS round-trip on loopback.
    let probe_client = ReplicationClient::with_tls(
        id_replica(1),
        ClientConfig::new(addr1, REPL_TOKEN),
        &trusted_ca,
        &trusted_crt,
        &trusted_key,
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
    drain_daemon(&mut proc1, &node1.socket);
    drain_daemon(&mut proc2, &node2.socket);
    drain_daemon(&mut proc3, &node3.socket);

    // Confirm exact mTLS-replicated Block parity on all 3 drained nodes!
    for image in [&node1.image, &node2.image, &node3.image] {
        let offline = pool::OfflinePool::open(std::slice::from_ref(image), small_limits()).unwrap();
        let blk = offline.block_owner(ShardId(1));
        let mut actual = vec![0u8; 8 * SECTOR_BYTES];
        blk.read(access, 0, &mut actual).unwrap();
        assert_eq!(actual, payload);
    }
    let _ = (&node1.root, &node2.catchup, &node3.shards);
}
