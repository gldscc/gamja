//! Integration tests for `apps/agent` zero-ms write-path `ShieldDetector`,
//! `__gamja_shield` `StateStore` RPC, `CloudEvent` emission, and quarantine enforcement.

use super::table_vector_runtime::free_agent_config;
use contracts::{
    ObjectService, StateStore,
    events::{CloudEvent, EventSeverity},
    security_shield::{
        QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal, RANSOMWARE_SUSPECTED_EVENT_TYPE,
        RansomwareAlertPayload, ShieldPolicy, ShieldStatusReply,
    },
};
use gamja_agent::{
    AgentNode,
    agent::{SHIELD_STATE_NS, ShieldEventSink, with_shield_principal},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{ClientConfig, ObjectClient, StateClient};
use volume::Limits;

struct RecordingSink {
    events: Mutex<Vec<CloudEvent>>,
}

impl ShieldEventSink for RecordingSink {
    fn emit(&self, event: &CloudEvent) -> Result<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let hashed = blake3::hash(&state.to_le_bytes());
        let remaining = len - out.len();
        let take = remaining.min(32);
        out.extend_from_slice(&hashed.as_bytes()[..take]);
        state = state.wrapping_add(1);
    }
    out
}

fn open_agent(image: &std::path::Path, bucket: &str, dataset: u64) -> Result<AgentNode> {
    drop(pool::Pool::create_image(
        image,
        64 << 20,
        Limits::default(),
    )?);
    let mut cfg = free_agent_config(image, false);
    cfg.buckets = BTreeMap::from([(bucket.to_owned(), dataset)]);
    AgentNode::start(cfg)
}

#[test]
fn agent_precompressed_burst_zero_fp_and_high_entropy_burst_emits_cloudevent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("agent-shield.img");
    let node = open_agent(&image, "finance", 10)?;
    let sink = Arc::new(RecordingSink {
        events: Mutex::new(Vec::new()),
    });
    node.attach_shield_event_sink(sink.clone());
    let mut rx = node.subscribe_shield_events();

    node.shield_detector().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })?;

    let token = "gamja-agent-table-vector-runtime-32b";
    let obj_client = ObjectClient::with_config(ClientConfig::new(node.rpc_addr(), token), 1)?
        .with_scope("user")?;
    let shield_state =
        StateClient::with_config(ClientConfig::new(node.rpc_addr(), token), SHIELD_STATE_NS)?;

    // 1. Pre-compressed .parquet and .png high-entropy burst -> 0 alerts (0% FP).
    for i in 0..10u64 {
        let mut parquet = b"PAR1".to_vec();
        parquet.extend_from_slice(&pseudo_random_bytes(32 * 1024, 10 + i));
        obj_client.put_object(
            DatasetId(10),
            &format!("lake/part-{i:02}.parquet"),
            &mut Cursor::new(&parquet),
            ObjectCondition::Missing,
            b"application/octet-stream",
        )?;

        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&pseudo_random_bytes(32 * 1024, 200 + i));
        obj_client.put_object(
            DatasetId(10),
            &format!("assets/img-{i:02}.png"),
            &mut Cursor::new(&png),
            ObjectCondition::Missing,
            b"image/png",
        )?;
    }
    assert_eq!(node.shield_detector().suspected_alerts_total(), 0);
    assert!(sink.events.lock().unwrap().is_empty());

    // 2. Compressible CSV writes -> pool Zstd compresses them cleanly -> 0 alerts.
    for i in 0..8u64 {
        let csv = format!("row,acct,bal\n{i},core,{}\n", i * 50)
            .repeat(1024)
            .into_bytes();
        obj_client.put_object(
            DatasetId(10),
            &format!("docs/report-{i:02}.csv"),
            &mut Cursor::new(&csv),
            ObjectCondition::Missing,
            b"text/csv",
        )?;
    }
    assert_eq!(node.shield_detector().suspected_alerts_total(), 0);

    // 3. High-entropy encrypted overwrite burst on .csv -> pool stores RAW -> ShieldDetector emits CloudEvent!
    for i in 0..10u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 1000 + i);
        obj_client.put_object(
            DatasetId(10),
            &format!("docs/report-{i:02}.csv"),
            &mut Cursor::new(&encrypted),
            ObjectCondition::Any,
            b"application/octet-stream",
        )?;
    }

    let emitted = sink.events.lock().unwrap().clone();
    assert!(
        !emitted.is_empty(),
        "expected ransomware_suspected event in sink"
    );
    let evt = &emitted[0];
    assert_eq!(evt.event_type, RANSOMWARE_SUSPECTED_EVENT_TYPE);
    assert_eq!(evt.severity, EventSeverity::Critical);
    let payload = RansomwareAlertPayload::from_cloud_event(evt)?;
    assert_eq!(payload.bucket, "finance");
    assert!(payload.burst_ops >= 8);
    assert!(payload.observed_ratio_pct >= 96);

    let bcast_evt = rx
        .try_recv()
        .expect("broadcast channel should receive alert");
    assert_eq!(bcast_evt.event_type, RANSOMWARE_SUSPECTED_EVENT_TYPE);

    let raw_status = shield_state.load("status")?.expect("shield status");
    let status: ShieldStatusReply = serde_json::from_slice(&raw_status).unwrap();
    assert!(status.suspected_alerts_total >= 1);

    // 4. Quarantine enforcement on AgentNode write path + __gamja_shield StateStore sync.
    let q_rec = QuarantinedPrincipal {
        principal_id: "user:mallory".into(),
        reason: "ransomware burst".into(),
        incident_id: "inc-agent-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_700_000_500,
        quarantined_by: "native-decision-engine".into(),
    };
    shield_state.save("quarantine", &serde_json::to_vec(&q_rec).unwrap())?;
    assert!(node.is_quarantined("user:mallory"));

    let err = with_shield_principal("user:mallory", || {
        node.shield_runtime().check_write_allowed("user:mallory")
    })
    .unwrap_err();
    assert!(matches!(err, Error::Conflict(ref msg) if msg == QUARANTINED_PRINCIPAL_MESSAGE));
    node.shield_runtime().check_read_allowed("user:mallory")?;
    node.shield_runtime().quarantine().set_block_reads(true);
    let read_err = node
        .shield_runtime()
        .check_read_allowed("user:mallory")
        .unwrap_err();
    assert!(matches!(read_err, Error::Conflict(ref msg) if msg == QUARANTINED_PRINCIPAL_MESSAGE));
    node.shield_runtime().quarantine().set_block_reads(false);

    // Also quarantine the live RPC principal (`agent:data-plane`) and verify ObjectClient write fails closed.
    let q_agent = QuarantinedPrincipal {
        principal_id: "agent:data-plane".into(),
        reason: "quarantine RPC check".into(),
        incident_id: "inc-agent-2".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_700_000_501,
        quarantined_by: "native-decision-engine".into(),
    };
    shield_state.save("quarantine", &serde_json::to_vec(&q_agent).unwrap())?;
    let rpc_err = obj_client
        .put_object(
            DatasetId(10),
            "docs/blocked.csv",
            &mut Cursor::new(b"should be rejected"),
            ObjectCondition::Any,
            b"text/csv",
        )
        .unwrap_err();
    assert!(matches!(rpc_err, Error::Conflict(ref msg) if msg == QUARANTINED_PRINCIPAL_MESSAGE));
    shield_state.remove("quarantine/agent:data-plane")?;
    obj_client.put_object(
        DatasetId(10),
        "docs/allowed-after-release.csv",
        &mut Cursor::new(b"ok after release"),
        ObjectCondition::Missing,
        b"text/csv",
    )?;

    shield_state.remove("quarantine/user:mallory")?;
    assert!(!node.is_quarantined("user:mallory"));
    with_shield_principal("user:mallory", || {
        node.shield_runtime().check_write_allowed("user:mallory")
    })?;

    drop(obj_client);
    drop(shield_state);
    std::thread::sleep(Duration::from_millis(20));
    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_shield_boundaries_create_exclusion_exemptions_and_delete_locked_chain() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("agent-shield-boundaries.img");
    let node = open_agent(&image, "finance", 10)?;
    let sink = Arc::new(RecordingSink {
        events: Mutex::new(Vec::new()),
    });
    node.attach_shield_event_sink(sink.clone());

    node.shield_detector().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 6,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: vec!["svc:restic-agent".into()],
        exempt_buckets: Vec::new(),
    })?;

    let token = "gamja-agent-table-vector-runtime-32b";
    let obj_client = ObjectClient::with_config(ClientConfig::new(node.rpc_addr(), token), 1)?
        .with_scope("user")?;

    // 1. Bulk new encrypted archive Creates -> 0 alerts (0% FP).
    for i in 0..10u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 50 + i);
        obj_client.put_object(
            DatasetId(10),
            &format!("restic/data/{i:02}/chunk-{i}.bin"),
            &mut Cursor::new(&encrypted),
            ObjectCondition::Missing,
            b"application/octet-stream",
        )?;
    }
    assert_eq!(node.shield_detector().suspected_alerts_total(), 0);

    // 2. Exempt principal -> 0 alerts even on destructive overwrite + .locked.
    with_shield_principal("svc:restic-agent", || {
        for i in 0..8u64 {
            assert!(
                node.shield_detector()
                    .record_write(contracts::shield::WriteObservation {
                        principal: "svc:restic-agent",
                        bucket: "finance",
                        key: &format!("docs/exempt-{i}.csv.locked"),
                        magic: b"\xaa\xbb\xcc\xdd",
                        raw_bytes: 32 * 1024,
                        compressed_bytes: 32 * 1024,
                        is_overwrite_or_delete: true,
                        now_ms: 1_700_000_000 + i,
                    })
                    .is_none()
            );
        }
    });
    assert_eq!(node.shield_detector().suspected_alerts_total(), 0);

    // 3. Definite ransomware: seed clean files -> DELETE -> Create .locked new keys.
    for i in 0..6u64 {
        let csv = format!("id,val\n{i},{}\n", i * 10).repeat(512).into_bytes();
        obj_client.put_object(
            DatasetId(10),
            &format!("docs/victim-{i:02}.csv"),
            &mut Cursor::new(&csv),
            ObjectCondition::Missing,
            b"text/csv",
        )?;
    }
    for i in 0..6u64 {
        obj_client.delete_object(
            DatasetId(10),
            &format!("docs/victim-{i:02}.csv"),
            ObjectCondition::Any,
        )?;
    }
    for i in 0..6u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 900 + i);
        obj_client.put_object(
            DatasetId(10),
            &format!("docs/victim-{i:02}.csv.locked"),
            &mut Cursor::new(&encrypted),
            ObjectCondition::Missing,
            b"application/octet-stream",
        )?;
    }

    let emitted = sink.events.lock().unwrap().clone();
    assert!(
        !emitted.is_empty(),
        "delete + .locked create chain must emit definite alert"
    );
    let payload = RansomwareAlertPayload::from_cloud_event(&emitted[0])?;
    assert_eq!(payload.delete_ops, 6);
    assert_eq!(payload.extension_mutated_ops, 6);
    assert!(payload.has_definite_ransomware_signal());

    drop(obj_client);
    std::thread::sleep(Duration::from_millis(20));
    node.shutdown()?;
    Ok(())
}
