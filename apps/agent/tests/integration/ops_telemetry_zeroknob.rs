use contracts::ObjectService;
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{
        EcSettings, GcSettings, MemoryLimits, StorageSettings, resolve_zero_knob_limits_from,
    },
};
use model::{DatasetId, ObjectCondition, Result};
use pool::{OPS_KEY_PREFIX, Pool, TELEMETRY_RING_CAPACITY_BYTES};
use std::{
    collections::BTreeMap,
    io::Cursor,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};
use transport::{ClientConfig, ObjectClient};

const TEST_TOKEN: &str = "ops-telemetry-zeroknob-token-32b";

fn base_agent_config(image: &Path, approval_dir: Option<&Path>) -> AgentConfig {
    AgentConfig {
        node_id: "agent-ops-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image.to_path_buf()],
        approval_directory: approval_dir.map(Path::to_path_buf),
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: None,
        heartbeat_interval_ms: 1_000,
        limits: MemoryLimits {
            memory_bytes: Some(32 << 20),
            ..MemoryLimits::default()
        },
        storage: StorageSettings::default(),
        gc: GcSettings {
            interval_secs: 0,
            scrub_interval_secs: 0,
            ..GcSettings::default()
        },
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 10,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(TEST_TOKEN.into()),
        token_file: None,
        allow_console_admin: false,
        buckets_enabled: true,
        shares_enabled: false,
        buckets: BTreeMap::from([("ops".into(), 1)]),
        nfs_root: None,
        block: None,
        replication: None,
    }
}

#[test]
fn agent_zero_knob_defaults_and_explicit_overrides() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("zk.img");
    let limits = volume::Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, limits.clone())?);

    let cfg = base_agent_config(&img, None);
    let resolved = resolve_zero_knob_limits_from(
        16 * 1024 * 1024 * 1024,
        8,
        4,
        Some(8 * 1024 * 1024 * 1024),
        &cfg,
        &limits,
    );
    assert_eq!(
        resolved.hardware.effective_ram_bytes,
        8 * 1024 * 1024 * 1024
    );
    assert!(resolved.max_connections >= 64);
    assert!(resolved.memtable_budget_bytes > 0);
    assert!(resolved.wal_group_commit_max >= 64);
    assert!(resolved.rebuild_iops_cap >= 200);
    assert_eq!(resolved.scrub_iops_cap, 2_000);
    assert_eq!(resolved.background_worker_threads, 8);

    // Explicit overrides win over computed Zero-Knob defaults.
    let mut overridden = cfg.clone();
    overridden.storage.max_connections = Some(222);
    overridden.storage.memtable_budget_bytes = Some(16 << 20);
    overridden.storage.wal_group_commit_max = Some(99);
    overridden.storage.rebuild_iops_cap = Some(3_333);
    overridden.storage.scrub_iops_cap = Some(444);
    overridden.storage.background_worker_threads = Some(6);
    let ov =
        resolve_zero_knob_limits_from(16 * 1024 * 1024 * 1024, 8, 4, None, &overridden, &limits);
    assert_eq!(ov.max_connections, 222);
    assert_eq!(ov.memtable_budget_bytes, 16 << 20);
    assert_eq!(ov.wal_group_commit_max, 99);
    assert_eq!(ov.rebuild_iops_cap, 3_333);
    assert_eq!(ov.scrub_iops_cap, 444);
    assert_eq!(ov.background_worker_threads, 6);

    let node = AgentNode::start(cfg)?;
    let tuning = node.zero_knob_tuning();
    assert!(tuning.max_connections >= 64);
    assert!(tuning.memtable_budget_bytes > 0);
    assert!(tuning.wal_group_commit_max >= 64);
    assert!(tuning.rebuild_iops_cap >= 200);
    assert!(tuning.scrub_iops_cap >= 100);
    assert!(tuning.background_worker_threads >= 1);
    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_telemetry_ring_and_gamja_ops_rollups_with_fence_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("telem.img");
    let limits = volume::Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, limits)?);

    let cfg = base_agent_config(&img, None);
    let node = AgentNode::start(cfg)?;

    let ring = node.telemetry_ring().expect("telemetry ring active");
    assert_eq!(ring.capacity_bytes(), TELEMETRY_RING_CAPACITY_BYTES);
    assert!(ring.path().ends_with("telemetry.ring"));
    assert!(ring.path().is_file());

    // Perform P0/P1 object traffic, then sample P2 rollups into `_gamja_ops` (`b"\x82ops/"`).
    let obj_client = ObjectClient::with_config(ClientConfig::new(node.rpc_addr(), TEST_TOKEN), 1)?
        .with_scope("user")?;
    let payload = vec![0x42u8; 4096];
    obj_client.put_object(
        DatasetId(1),
        "probe.bin",
        &mut Cursor::new(&payload),
        ObjectCondition::Missing,
        b"ok",
    )?;

    let report = node.sample_telemetry_once()?;
    assert!(report.flushed_1m > 0);

    let store = node.raw_store().expect("raw store");
    let snap = store.snapshot()?;
    let mut rows = snap.export(Some(OPS_KEY_PREFIX))?;
    let mut ops_count = 0usize;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(OPS_KEY_PREFIX) {
            break;
        }
        ops_count += 1;
    }
    assert!(ops_count > 0);
    drop(rows);

    // When store writer is busy, non-blocking P2 sampling spills cleanly to telemetry.ring without blocking P0/P1.
    let active_tx = store.begin_write()?;
    let fallback_report = node.sample_telemetry_once()?;
    assert!(fallback_report.spilled_to_ring > 0);
    assert!(!ring.read_recent(16)?.is_empty());
    drop(active_tx);

    // Next sample drains spilled ring records back into `_gamja_ops` (`b"\x82ops/"`).
    let drained_report = node.sample_telemetry_once()?;
    assert!(drained_report.flushed_1m > 0);

    node.shutdown()?;
    Ok(())
}
