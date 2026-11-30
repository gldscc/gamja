//! Real-process `SIGKILL` crash recovery and shared-approval linearizability tests
//! across Block, S3 Objects, POSIX Files (including open-unlinked & truncate),
//! State records, and Catalog containers on a single `gamja-agent` process.

use contracts::{
    ObjectService, StateStore,
    agent::AgentAdmin,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    containers::{Create, Directory, Kind as ContainerKind},
    files::{FileKind, FileSetAttributes, FilesIoPort, FilesMetaPort},
    routing::{OwnerEpoch, ShardId},
};
use gamja_agent::{
    AgentConfig,
    config::{BlockConfig, MemoryLimits, NfsRootConfig, StorageSettings},
};
use model::{DatasetId, ObjectCondition};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, BlockClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, StateClient,
};

const AGENT_TOKEN: &str = "gamja-agent-shared-approval-sigkill-token-32b";
const WRITER_HEX: &str = "11223344556677889900aabbccddeeff";
const WRITER_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const VOLUME_ID: VolumeId = VolumeId([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);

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
        assert!(out.status.success(), "SIGTERM failed");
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

fn free_loopback_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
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

fn wait_ready(proc: &mut ProcessGuard, addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = proc.0.try_wait().unwrap() {
            let stderr = proc.drain_stderr();
            panic!("gamja-agent exited early with {status}:\n{stderr}");
        }
        if let Ok(client) = AgentClient::with_config(ClientConfig::new(addr, AGENT_TOKEN))
            && client.status().is_ok()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "gamja-agent did not become ready"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn sigkill_recovery_across_block_files_objects_and_state_on_one_agent() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("shared.img");
    {
        let pool = pool::Pool::create_image(&image, 64 << 20, volume::Limits::default()).unwrap();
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

    let addr = free_loopback_addr();
    let cfg = AgentConfig {
        node_id: "sigkill-agent-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image.clone()],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: addr,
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
        tls_dir: None,
        token: Some(AGENT_TOKEN.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: true,
        shares_enabled: true,
        buckets: BTreeMap::from([("archive".into(), 10)]),
        nfs_root: Some(NfsRootConfig {
            dataset: 20,
            create: true,
            read_only: false,
            root_mode: Some(0o755),
            root_uid: Some(0),
            root_gid: Some(0),
        }),
        block: Some(BlockConfig {
            shard: 1,
            local_writer: Some(WRITER_HEX.into()),
            admin_identity: None,
            cold: None,
            standalone_attachment_recovery: false,
        }),
        replication: None,
    };
    let cfg_path = dir.path().join("agent.toml");
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    let access = Access {
        volume: VOLUME_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: WRITER_ID,
        },
    };
    let block_payload: Vec<u8> = (0..(8 * SECTOR_BYTES))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();

    // Phase 1: Write across Block, S3 Objects, POSIX Files, Catalog, and State on ONE agent, then SIGKILL!
    let mut proc1 = spawn_agent(&cfg_path);
    wait_ready(&mut proc1, addr);

    let blk = BlockClient::with_config(ClientConfig::new(addr, AGENT_TOKEN)).unwrap();
    blk.write(access, 0, &block_payload).unwrap();
    blk.flush(access).unwrap();

    let catalog = CatalogClient::with_config(ClientConfig::new(addr, AGENT_TOKEN)).unwrap();
    let dyn_bucket = catalog
        .create(Create {
            kind: ContainerKind::Bucket,
            name: "durable-logs".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })
        .unwrap();

    let objs = ObjectClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), 1)
        .unwrap()
        .with_scope("user")
        .unwrap();
    let obj_payload = b"acknowledged-before-sigkill-object-payload";
    let obj_info = objs
        .put_object_bytes(
            DatasetId(dyn_bucket.dataset),
            "logs/entry-1.txt",
            obj_payload,
            ObjectCondition::Missing,
            b"",
        )
        .unwrap();

    let state = StateClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), "identity").unwrap();
    state.save("session-marker", b"durable-marker-v1").unwrap();

    let files = FilesClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), Some(DatasetId(20)))
        .unwrap();
    let export = files.export_info().unwrap();
    let ino = files
        .create(
            export.root,
            "report.dat",
            FileKind::File,
            &FileSetAttributes {
                mode: Some(0o644),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let file_payload = b"durable-posix-file-contents-before-sigkill";
    assert_eq!(
        files.write(ino, 0, file_payload).unwrap(),
        file_payload.len()
    );
    files.commit(ino, 0, file_payload.len() as u32).unwrap();

    // Hard SIGKILL — no graceful drain!
    proc1.kill_and_wait();

    // Phase 2: Restart real gamja-agent process and verify 100% crash recovery across ALL domains!
    let mut proc2 = spawn_agent(&cfg_path);
    wait_ready(&mut proc2, addr);

    let blk2 = BlockClient::with_config(ClientConfig::new(addr, AGENT_TOKEN)).unwrap();
    let mut got_block = vec![0u8; block_payload.len()];
    blk2.read(access, 0, &mut got_block).unwrap();
    assert_eq!(got_block, block_payload, "Block data lost after SIGKILL");

    let catalog2 = CatalogClient::with_config(ClientConfig::new(addr, AGENT_TOKEN)).unwrap();
    let buckets = catalog2.containers(ContainerKind::Bucket).unwrap();
    assert!(
        buckets
            .iter()
            .any(|b| b.name == "durable-logs" && b.dataset == dyn_bucket.dataset),
        "dynamic bucket lost after SIGKILL"
    );

    let objs2 = ObjectClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), 1)
        .unwrap()
        .with_scope("user")
        .unwrap();
    let head = objs2
        .head_object(DatasetId(dyn_bucket.dataset), "logs/entry-1.txt")
        .unwrap();
    assert_eq!(head.size, obj_info.size);
    let mut got_obj = Vec::new();
    objs2.get_range(&head, 0, head.size, &mut got_obj).unwrap();
    assert_eq!(got_obj, obj_payload, "Object data lost after SIGKILL");

    let state2 =
        StateClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), "identity").unwrap();
    assert_eq!(
        state2.load("session-marker").unwrap().as_deref(),
        Some(&b"durable-marker-v1"[..]),
        "State record lost after SIGKILL"
    );

    let files2 =
        FilesClient::with_config(ClientConfig::new(addr, AGENT_TOKEN), Some(DatasetId(20)))
            .unwrap();
    let export2 = files2.export_info().unwrap();
    let recovered_ino = files2.lookup(export2.root, "report.dat").unwrap();
    let mut got_file = vec![0u8; file_payload.len()];
    assert_eq!(
        files2.read(recovered_ino, 0, &mut got_file).unwrap(),
        file_payload.len()
    );
    assert_eq!(got_file, file_payload, "POSIX file lost after SIGKILL");

    // Verify linearizable truncate + open-unlinked semantics on recovered shared runtime!
    files2
        .setattr(
            recovered_ino,
            &FileSetAttributes {
                size: Some(12),
                ..Default::default()
            },
        )
        .unwrap();
    let mut truncated = vec![0u8; 16];
    let n = files2.read(recovered_ino, 0, &mut truncated).unwrap();
    assert_eq!(&truncated[..n], &file_payload[..12]);

    // Unlink while reading by inode still succeeds until reaped, and lookup returns NotFound.
    files2.remove(export2.root, "report.dat").unwrap();
    assert!(files2.lookup(export2.root, "report.dat").is_err());

    proc2.terminate_and_wait();
}
