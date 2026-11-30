#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/asymmetric_replication.rs"]
mod asymmetric_replication;
#[path = "integration/auto_rag_runtime.rs"]
mod auto_rag_runtime;
#[path = "integration/branch_runtime.rs"]
mod branch_runtime;
#[path = "integration/ops_telemetry_zeroknob.rs"]
mod ops_telemetry_zeroknob;
#[path = "integration/shared_approval.rs"]
mod shared_approval;
#[path = "integration/shield_runtime.rs"]
mod shield_runtime;
#[path = "integration/table_hybrid_runtime.rs"]
mod table_hybrid_runtime;
#[path = "integration/table_vector_runtime.rs"]
mod table_vector_runtime;
#[path = "integration/wave2c_features.rs"]
mod wave2c_features;

use contracts::{
    ObjectService, StateStore,
    agent::{AgentAdmin, DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{FileKind, FileSetAttributes, FilesIoPort, FilesMetaPort},
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{BlockConfig, EcSettings, GcSettings, MemoryLimits, NfsRootConfig, StorageSettings},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};
use transport::{
    AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, StateClient,
    bootstrap::write_pki_files_atomic,
    pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop,
        unix_now_secs,
    },
};

fn http_get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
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

#[test]
fn standalone_agent_multiplexes_owner_services_admin_and_prometheus_metrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("agent.img");
    let pool = pool::Pool::create_image(&image, 32 << 20, volume::Limits::default())?;
    drop(pool);

    let token = "gamja-agent-standalone-test-token-32b";
    let cfg = AgentConfig {
        node_id: "agent-standalone-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        heartbeat_interval_ms: 1_000,
        limits: MemoryLimits::default(),
        storage: StorageSettings::default(),
        gc: GcSettings::default(),
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 15,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(token.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: true,
        shares_enabled: true,
        buckets: BTreeMap::from([("photos".into(), 10)]),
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
            local_writer: Some("11".repeat(16)),
            admin_identity: None,
            cold: None,
            standalone_attachment_recovery: false,
        }),
        replication: None,
    };

    let node = AgentNode::start(cfg)?;
    let rpc_addr = node.rpc_addr();
    let metrics_addr = node.metrics_addr().expect("metrics listener");

    // 1. Catalog create/list + Objects put/get + State save/load + FilesPort CRUD.
    let catalog = CatalogClient::with_config(ClientConfig::new(rpc_addr, token))?;
    let buckets = catalog.containers(ContainerKind::Bucket)?;
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].name, "photos");
    assert!(!catalog.has_pending(DatasetId(10))?);

    let created_bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: "logs".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
    })?;
    let objects =
        ObjectClient::with_config(ClientConfig::new(rpc_addr, token), 1)?.with_scope("user")?;
    let put = objects.put_object_bytes(
        DatasetId(created_bucket.dataset),
        "hello.txt",
        b"gamja-agent-payload",
        ObjectCondition::Missing,
        b"",
    )?;
    let mut got = Vec::new();
    objects.get_range(&put, 0, put.size, &mut got)?;
    assert_eq!(got, b"gamja-agent-payload");

    let state = StateClient::with_config(ClientConfig::new(rpc_addr, token), "identity")?;
    state.save("k1", b"v1")?;
    assert_eq!(state.load("k1")?.as_deref(), Some(&b"v1"[..]));

    let files = FilesClient::with_config(ClientConfig::new(rpc_addr, token), Some(DatasetId(20)))?;
    let export = files.export_info().expect("export_info");
    assert_eq!(export.dataset, 20);
    let ino = files
        .create(
            export.root,
            "note.txt",
            FileKind::File,
            &FileSetAttributes {
                mode: Some(0o644),
                ..Default::default()
            },
            None,
        )
        .expect("files create");
    assert_eq!(files.write(ino, 0, b"hello-nfs").expect("files write"), 9);
    let mut buf = [0u8; 9];
    assert_eq!(files.read(ino, 0, &mut buf).expect("files read"), 9);
    assert_eq!(&buf, b"hello-nfs");

    // 2. AgentAdmin RPCs (status, telemetry, GC, capacity analysis, node state).
    let admin = AgentClient::with_config(ClientConfig::new(rpc_addr, token))?;
    let status = admin.status()?;
    assert_eq!(status.node_id, "agent-standalone-1");
    assert_eq!(status.node_state, NodeState::Active);
    let telemetry = admin.telemetry()?;
    assert_eq!(telemetry.devices.len(), 1);
    let gc = admin.trigger_online_gc(OnlineGcRequest::default())?;
    assert!(gc.generation > 0);
    let cap = admin.analyze_capacity()?;
    assert!(cap.generation > 0);
    let drain_res = admin.device_op(DeviceOpRequest::Drain { timeout_ms: None })?;
    assert!(drain_res.submitted);
    assert_eq!(admin.status()?.node_state, NodeState::Draining);

    // 3. :9090 /livez, /readyz, /metrics + maintenance readiness flip.
    assert_eq!(http_get(metrics_addr, "/livez")?.0, 200);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 200);
    let (code, prom) = http_get(metrics_addr, "/metrics")?;
    assert_eq!(code, 200);
    assert!(prom.contains("gamja_agent_info"));
    assert!(prom.contains("gamja_rpc_requests_total"));

    let maint = admin.set_node_state(NodeStateRequest {
        state: NodeState::Maintenance,
        reason: "planned inspection".into(),
    })?;
    assert_eq!(maint, NodeState::Maintenance);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 503);

    node.shutdown()?;
    Ok(())
}

#[test]
fn static_mtls_agent_enforces_spiffe_role_rbac_and_config_guards() -> Result<()> {
    // Non-loopback without TLS must fail closed.
    assert!(
        AgentConfig::from_env_with(|k| match k {
            "GAMJA_DEVICES" => Some("/tmp/does-not-matter.img".into()),
            "GAMJA_AGENT_BIND" => Some("0.0.0.0:7000".into()),
            "GAMJA_AGENT_TOKEN" => Some("a".repeat(32)),
            _ => None,
        })
        .is_err()
    );

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("mtls-agent.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        volume::Limits::default(),
    )?);

    let now = unix_now_secs();
    let (_, ca) = CaAuthority::generate("agent-test-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();

    let sign = |serial: u64, role: PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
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

    let (agent_cert, agent_key) = sign(2, PeerRole::Agent, "agent-mtls-1")?;
    let (s3_cert, s3_key) = sign(3, PeerRole::GatewayS3, "gw-s3-1")?;
    let (admin_cert, admin_key) = sign(4, PeerRole::CliAdmin, "cli-1")?;

    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &agent_cert, &agent_key)?;

    let cfg = AgentConfig::from_env_with(|k| match k {
        "GAMJA_NODE_ID" => Some("agent-mtls-1".into()),
        "GAMJA_DEVICES" => Some(image.to_string_lossy().into_owned()),
        "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
        "GAMJA_METRICS_BIND" => Some("off".into()),
        "GAMJA_TLS_DIR" => Some(tls_dir.to_string_lossy().into_owned()),
        "GAMJA_BUCKETS" => Some("archive=10".into()),
        _ => None,
    })?;
    let node = AgentNode::start(cfg)?;
    let addr = node.rpc_addr();

    // GatewayS3 allowed on user objects & s3-state, denied on protocol:registry & AgentAdmin.
    let s3_obj = ObjectClient::with_tls(ClientConfig::mtls(addr), 1, &ca_pem, &s3_cert, &s3_key)?
        .with_scope("user")?;
    s3_obj.put_object_bytes(DatasetId(10), "obj", b"ok", ObjectCondition::Missing, b"")?;
    let s3_reg = ObjectClient::with_tls(ClientConfig::mtls(addr), 1, &ca_pem, &s3_cert, &s3_key)?
        .with_scope("protocol:registry")?;
    assert!(matches!(
        s3_reg.head_object(DatasetId(10), "obj"),
        Err(Error::Unauthorized)
    ));
    let s3_admin = AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &s3_cert, &s3_key)?;
    assert!(matches!(
        s3_admin.trigger_online_gc(OnlineGcRequest::default()),
        Err(Error::Unauthorized)
    ));

    // CliAdmin allowed on AgentAdmin.
    let cli_admin =
        AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &admin_cert, &admin_key)?;
    assert_eq!(cli_admin.status()?.node_id, "agent-mtls-1");

    node.shutdown()?;
    Ok(())
}

#[test]
fn online_gc_rpc_prometheus_metrics_and_env_overrides() -> Result<()> {
    // 1. Verify GAMJA_GC_* environment variable overrides and validation bounds.
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("online-gc-agent.img");
    drop(pool::Pool::create_image(
        &image,
        384 << 20,
        volume::Limits::default(),
    )?);
    let token = "gamja-agent-online-gc-token-32bytes!";
    let cfg = AgentConfig::from_env_with(|k| match k {
        "GAMJA_NODE_ID" => Some("agent-gc-1".into()),
        "GAMJA_DEVICES" => Some(image.to_string_lossy().into_owned()),
        "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
        "GAMJA_METRICS_BIND" => Some("127.0.0.1:0".into()),
        "GAMJA_AGENT_TOKEN" => Some(token.into()),
        "GAMJA_AGENT_ALLOW_CONSOLE_ADMIN" => Some("true".into()),
        "GAMJA_BUCKETS" => Some("data=10".into()),
        "GAMJA_GC_INTERVAL_SECS" => Some("300".into()),
        "GAMJA_GC_BANDWIDTH_MIB_S" => Some("32".into()),
        "GAMJA_GC_SNAPSHOT_PIN_TTL_SECS" => Some("900".into()),
        "GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS" => Some("120".into()),
        _ => None,
    })?;
    assert_eq!(cfg.gc.interval_secs, 300);
    assert_eq!(cfg.gc.bandwidth_mib_s, 32);
    assert_eq!(cfg.gc.snapshot_pin_ttl_secs, 900);
    assert_eq!(cfg.gc.high_pressure_pin_ttl_secs, 120);

    // Invalid high_pressure_pin_ttl > snapshot_pin_ttl must fail closed.
    assert!(
        AgentConfig::from_env_with(|k| match k {
            "GAMJA_DEVICES" => Some(image.to_string_lossy().into_owned()),
            "GAMJA_AGENT_TOKEN" => Some(token.into()),
            "GAMJA_GC_SNAPSHOT_PIN_TTL_SECS" => Some("60".into()),
            "GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS" => Some("120".into()),
            _ => None,
        })
        .is_err()
    );

    // 2. Start live gamja-agent with background `gamja-online-gc` thread + :7000 + :9090.
    let node = AgentNode::start(cfg)?;
    let rpc_addr = node.rpc_addr();
    let metrics_addr = node.metrics_addr().expect("metrics listener");
    let store = node.raw_store().expect("live store");

    let objects =
        ObjectClient::with_config(ClientConfig::new(rpc_addr, token), 1)?.with_scope("user")?;
    let admin = AgentClient::with_config(ClientConfig::new(rpc_addr, token))?;

    // Write > 1 MiB dead object (streaming path -> volume data segment) + live object, then delete dead.
    let mut dead_payload = vec![0u8; 1_500_000];
    let mut seed = 0x1234_5678_9abc_def0u64;
    for b in &mut dead_payload {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *b = seed as u8;
    }
    let live_payload = vec![0x42u8; 256 * 1024];
    objects.put_object(
        DatasetId(10),
        "dead-stream",
        &mut std::io::Cursor::new(&dead_payload),
        ObjectCondition::Missing,
        &[],
    )?;
    let live_info = objects.put_object_bytes(
        DatasetId(10),
        "live-keep",
        &live_payload,
        ObjectCondition::Missing,
        &[],
    )?;
    objects.delete_object(DatasetId(10), "dead-stream", ObjectCondition::Any)?;
    store.seal_active_data_segments()?;

    // Hold an active snapshot across the first trigger to verify epoch-deferred pending_free metric!
    let pinned = store.snapshot()?;
    let dry = admin.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 10_000,
        dry_run: true,
    })?;
    assert!(!dry.ran);
    assert!(dry.detail.contains("dry_run"));

    let first = admin.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 30_000,
        dry_run: false,
    })?;
    assert!(first.ran);
    assert_eq!(first.reclaimed_bytes, 0);
    assert!(store.queued_pending_free_segments() >= 1);

    let (code, prom_pinned) = http_get(metrics_addr, "/metrics")?;
    assert_eq!(code, 200);
    assert!(prom_pinned.contains("gamja_gc_runs_total 1"));
    assert!(prom_pinned.contains("gamja_gc_pending_free_segments "));
    assert!(prom_pinned.contains("gamja_gc_oldest_pinned_snapshot_age_seconds "));
    assert!(prom_pinned.contains("gamja_gc_adaptive_threshold_percent 50"));

    // Drop pinned snapshot and trigger again -> physically reclaims >= 64 MiB segment!
    drop(pinned);
    let second = admin.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 30_000,
        dry_run: false,
    })?;
    assert!(second.ran);
    assert!(
        second.reclaimed_bytes >= volume::SEGMENT_BYTES,
        "expected >= 1 segment reclaimed after dropping pinned snapshot: {second:?}"
    );

    let status = admin.status()?;
    assert_eq!(status.disk.gc_runs_total, 2);
    assert!(status.disk.gc_reclaimed_bytes_total >= volume::SEGMENT_BYTES);
    assert_eq!(status.disk.gc_adaptive_threshold_percent, 50);

    let (code, prom_after) = http_get(metrics_addr, "/metrics")?;
    assert_eq!(code, 200);
    assert!(prom_after.contains("gamja_gc_runs_total 2"));
    assert!(prom_after.contains(&format!(
        "gamja_gc_reclaimed_bytes_total {}",
        status.disk.gc_reclaimed_bytes_total
    )));
    assert!(prom_after.contains("gamja_gc_adaptive_threshold_percent 50"));
    assert!(prom_after.contains("gamja_gc_oldest_pinned_snapshot_age_seconds 0"));
    assert!(prom_after.contains("gamja_gc_pending_free_segments "));

    // Verify surviving live object is 100% intact after online compaction & reclamation.
    let mut got = Vec::new();
    objects.get_range(&live_info, 0, live_info.size, &mut got)?;
    assert_eq!(got, live_payload);

    // Clean shutdown stops & joins `gamja-online-gc` without stalling drain.
    drop(store);
    node.shutdown()?;
    Ok(())
}
