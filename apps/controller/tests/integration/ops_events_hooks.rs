use super::common::{
    build_single_node_cluster, free_port, replica_id, sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{JoinTokenSpec, PeerRole},
    events::{
        CloudEvent, EventSeverity, HookDeliveryStatus, HookEventFilter, HookTargetPreset,
        HookUpsertRequest, OutboxReplayRequest,
    },
    ops::{IlmAction, IlmPolicy, IlmRule, RollupWindow, SnapshotSchedule, TenantQuota},
    replication::ReplicaRole,
};
use gamja_controller::{ControllerNode, api};
use model::Result;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use transport::{
    ControllerClient, ControllerHttpRequest,
    pki::{JoinToken, PeerPrincipal},
};

async fn spawn_toggle_webhook_server(
    status_code: Arc<AtomicU16>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let code = status_code.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 1024];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let reason = if code == 200 {
                    "OK"
                } else {
                    "Internal Server Error"
                };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/hook"), handle)
}

fn enroll_agent_ctrl_client(
    admin: &ControllerClient,
    seeds: &[String],
    node_id: &str,
) -> Result<ControllerClient> {
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some(node_id.to_owned()),
        ttl_secs: 600,
        max_uses: 1,
    })?;
    let tok = JoinToken::parse(&issued.token)?;
    let (cert, kp) = ControllerClient::enroll_with_token(
        seeds,
        &tok,
        node_id,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    ControllerClient::connect_mtls(
        seeds.to_vec(),
        cert.ca_cert_pem.as_bytes(),
        cert.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
}

#[test]
fn controller_outbox_sse_and_hooks_crud_test_dlq_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "ops-hooks-cluster")?;
    let pki_dir = dir.path().join("cli-pki");
    std::fs::create_dir_all(&pki_dir)?;
    std::fs::write(pki_dir.join("ca.crt"), &init.ca_cert_pem)?;
    std::fs::write(pki_dir.join("tls.crt"), &init.admin_cert_pem)?;
    std::fs::write(pki_dir.join("tls.key"), &init.admin_key_pem)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let status_code = Arc::new(AtomicU16::new(500));
    let (hook_url, srv) = rt.block_on(spawn_toggle_webhook_server(status_code.clone()));

    let node = ControllerNode::start(cfg)?;
    let client =
        ControllerClient::connect_mtls_files(vec![node.advertise_addr().to_owned()], &pki_dir)?;

    let upserted = client.upsert_hook(&HookUpsertRequest {
        id: "ops-slack".into(),
        name: "Ops Alerts".into(),
        preset: HookTargetPreset::Slack,
        url: hook_url,
        secret: Some("super-secret-whsec-9876".into()),
        enabled: true,
        dedup_window_secs: 0,
        filter: HookEventFilter {
            event_types: vec!["io.gamja.*".into()],
            min_severity: EventSeverity::Info,
            subjects: Vec::new(),
        },
    })?;
    assert_eq!(upserted.secret_masked.as_deref(), Some("****9876"));
    let listed = client.list_hooks()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].secret_masked.as_deref(), Some("****9876"));

    // Invoke POST /v1/ctrl/hooks/test while webhook returns 500 -> lands in DLQ.
    let handler = api::build_handler(node.consensus().clone());
    let admin_peer = PeerPrincipal {
        fingerprint: [0u8; 16],
        role: contracts::controller::PeerRole::CliAdmin,
        node_id: "bootstrap-admin".into(),
    };
    let test_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/hooks/test".into(),
        body: serde_json::to_vec(&serde_json::json!({
            "hook_id": "ops-slack",
            "event": CloudEvent::new(
                "test-evt-1",
                "gamja-controller/ctrl-1",
                "io.gamja.hook.test",
                1_700_000_000_000,
                "ops-slack",
                EventSeverity::Warning,
                serde_json::json!({"probe": true}),
            )
        }))
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(test_resp.status, 200);
    let test_rec: contracts::events::HookDeliveryRecord =
        serde_json::from_slice(&test_resp.body).unwrap();
    assert_eq!(test_rec.status, HookDeliveryStatus::DeadLetter);

    let dlq = client.list_hook_dlq()?;
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].hook_id, "ops-slack");

    // Flip webhook to 200 and replay DLQ entry via RPC.
    status_code.store(200, Ordering::SeqCst);
    let replayed = client.replay_hook_dlq(&dlq[0].entry_id)?;
    assert_eq!(replayed.status, HookDeliveryStatus::Delivered);
    assert!(client.list_hook_dlq()?.is_empty());

    // Trigger a transactional outbox transition (quota upsert + node state transition).
    let _ = client.upsert_tenant_quota(&TenantQuota {
        tenant_id: "tenant-alpha".into(),
        soft_bytes: 1024,
        hard_bytes: 2048,
        max_iops: 500,
        max_bandwidth_bps: 10_000_000,
        warn_at_pct: 80,
    })?;

    let outbox = client.list_outbox_events(0, 64)?;
    assert!(!outbox.is_empty());
    assert!(
        outbox
            .iter()
            .any(|r| r.event.event_type == "io.gamja.quota.updated")
    );

    let replayed_outbox = client.replay_outbox(&OutboxReplayRequest {
        from_seq: 1,
        to_seq: None,
        hook_id: Some("ops-slack".into()),
        limit: 16,
    })?;
    assert_eq!(replayed_outbox.len(), outbox.len());

    // Verify GET /v1/events/stream SSE formatting.
    let sse_resp = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/events/stream?since_seq=0".into(),
        body: Vec::new(),
        peer: Some(admin_peer),
        fingerprint: None,
    }));
    assert_eq!(sse_resp.status, 200);
    assert_eq!(sse_resp.content_type, "text/event-stream");
    let sse_text = String::from_utf8(sse_resp.body).unwrap();
    assert!(sse_text.contains("id: 1\n"));
    assert!(sse_text.contains("event: io.gamja.quota.updated\n"));
    assert!(sse_text.contains(": keepalive\n\n"));

    client.delete_hook("ops-slack")?;
    assert!(client.list_hooks()?.is_empty());

    srv.abort();
    node.shutdown()?;
    Ok(())
}

#[test]
fn controller_ops_quotas_ilm_backup_doctor_preflight_topology_and_upgrade_gate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "ops-ctrl-cluster")?;
    let pki_dir = dir.path().join("cli-pki");
    std::fs::create_dir_all(&pki_dir)?;
    std::fs::write(pki_dir.join("ca.crt"), &init.ca_cert_pem)?;
    std::fs::write(pki_dir.join("tls.crt"), &init.admin_cert_pem)?;
    std::fs::write(pki_dir.join("tls.key"), &init.admin_key_pem)?;

    let mut node = ControllerNode::start(cfg.clone())?;
    let seeds = vec![node.advertise_addr().to_owned()];
    let client = ControllerClient::connect_mtls_files(seeds.clone(), &pki_dir)?;
    let agent1_client = enroll_agent_ctrl_client(&client, &seeds, "agent-1")?;
    let agent2_client = enroll_agent_ctrl_client(&client, &seeds, "agent-2")?;

    // Register two agents at version 0.1.0.
    let mut s1 = sample_agent_status(
        replica_id(10),
        "agent-1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    s1.version = "0.1.0".into();
    let mut s2 = sample_agent_status(
        replica_id(11),
        "agent-2",
        SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
        ReplicaRole::Follower,
        NodeState::Active,
    );
    s2.version = "0.1.0".into();
    agent1_client.heartbeat(&sample_heartbeat(s1.clone()))?;
    agent2_client.heartbeat(&sample_heartbeat(s2.clone()))?;

    let quota = client.upsert_tenant_quota(&TenantQuota {
        tenant_id: "acme".into(),
        soft_bytes: 1000,
        hard_bytes: 2000,
        max_iops: 100,
        max_bandwidth_bps: 1_000_000,
        warn_at_pct: 80,
    })?;
    assert_eq!(quota.tenant_id, "acme");
    assert_eq!(client.list_tenant_quotas()?.len(), 1);

    let ilm = client.upsert_ilm_policy(&IlmPolicy {
        policy_id: "logs-cold".into(),
        dataset: "logs".into(),
        rules: vec![IlmRule {
            id: "r1".into(),
            prefix: "2025/".into(),
            action: IlmAction::TransitionCold { after_days: 30 },
            enabled: true,
        }],
        updated_at_ms: 0,
    })?;
    assert_eq!(ilm.policy_id, "logs-cold");
    assert_eq!(client.list_ilm_policies()?.len(), 1);

    let sched = client.upsert_snapshot_schedule(&SnapshotSchedule {
        schedule_id: "nightly".into(),
        dataset: "logs".into(),
        interval_secs: 3600,
        keep_last: 7,
        max_age_secs: 604_800,
        enabled: true,
        last_run_ms: None,
    })?;
    assert_eq!(sched.schedule_id, "nightly");
    assert_eq!(client.list_snapshot_schedules()?.len(), 1);

    let telem = client.cluster_telemetry(RollupWindow::OneMin)?;
    assert_eq!(telem.total_nodes, 2);
    assert_eq!(telem.healthy_nodes, 2);

    let doctor = client.doctor_report()?;
    assert!(!doctor.checks.is_empty());

    let preflight = client.preflight_report()?;
    assert!(preflight.ready);
    assert!(preflight.limits.is_some());

    let topo = client.topology_plan()?;
    assert_eq!(topo.total_nodes, 2);
    assert!(!topo.recommendations.is_empty());

    let plan = client.upgrade_plan("0.2.0")?;
    assert!(plan.can_proceed);
    assert_eq!(plan.current_min_version, "0.1.0");
    assert_eq!(plan.node_order, vec!["agent-2", "agent-1"]);

    // Verify fails before all agents reach 0.2.0 (feature flags NOT activated yet).
    let pre_verify = client.upgrade_verify("0.2.0")?;
    assert!(!pre_verify.verified);
    assert_eq!(pre_verify.nodes_remaining, 2);
    assert_ne!(pre_verify.feature_gate.min_node_version, "0.2.0".to_owned());

    // Upgrade both agents to 0.2.0 and re-verify -> ClusterFeatureGate activates!
    s1.version = "0.2.0".into();
    s2.version = "0.2.0".into();
    agent1_client.heartbeat(&sample_heartbeat(s1))?;
    agent2_client.heartbeat(&sample_heartbeat(s2))?;

    let post_verify = client.upgrade_verify("0.2.0")?;
    assert!(post_verify.verified);
    assert_eq!(post_verify.nodes_at_target, 2);
    assert_eq!(post_verify.nodes_remaining, 0);
    assert_eq!(post_verify.feature_gate.min_node_version, "0.2.0");
    assert_eq!(
        post_verify.feature_gate.active_features,
        post_verify.feature_gate.supported_features
    );

    // Restart controller and confirm persisted outbox, quotas, ILM, schedules, and ClusterFeatureGate survive.
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;
    let restarted =
        ControllerClient::connect_mtls_files(vec![node.advertise_addr().to_owned()], &pki_dir)?;
    assert_eq!(restarted.list_tenant_quotas()?.len(), 1);
    assert_eq!(restarted.list_ilm_policies()?.len(), 1);
    assert_eq!(restarted.list_snapshot_schedules()?.len(), 1);
    assert!(
        restarted
            .list_outbox_events(0, 64)?
            .iter()
            .any(|e| e.event.event_type == "io.gamja.upgrade.feature_gate_activated")
    );
    assert_eq!(
        restarted
            .upgrade_plan("0.2.0")?
            .feature_gate
            .min_node_version,
        "0.2.0"
    );
    node.shutdown()?;
    Ok(())
}
