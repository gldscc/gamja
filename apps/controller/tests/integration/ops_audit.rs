use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, build_single_node_cluster, de, enroll_peer,
    free_port, mk_admin, peer, replica_id, sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{
        AdminOpReply, AdminOpRequest, AuditEntry, AuditListRequest, PeerRole, verify_audit_chain,
    },
    events::{
        CloudEvent, EventSeverity, HookDeliveryRecord, HookDeliveryStatus, OutboxReplayRequest,
    },
    ops::RollupWindow,
    replication::ReplicaRole,
};
use gamja_controller::{
    ControllerNode,
    store::{ControllerStore, NAMESPACE},
};
use kv::{Database, TableDefinition};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use volume::{Limits, Store, device::Group};

async fn spawn_toggle_webhook(code: Arc<AtomicU16>) -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let c = code.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = s.read(&mut [0u8; 4096]).await;
                let r = format!(
                    "HTTP/1.1 {c} {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    if c == 200 { "OK" } else { "Err" }
                );
                let _ = s.write_all(r.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/hook"), h)
}
fn exec_j(a: &transport::ControllerClient, raw: &str) -> Result<AdminOpReply> {
    a.admin_execute(&de::<AdminOpRequest>(raw))
}

#[test]
fn admin_ops_audit_hooks_quotas_ilm_upgrade_and_tamper_e2e() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "ops-audit-cluster")?;
    cfg.allow_loopback_hooks = true;
    let (state_dir, gid, rid, seeds) = (
        cfg.state_dir.clone(),
        cfg.group_id,
        cfg.replica_id,
        vec![cfg.advertise_addr.clone()],
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let code = Arc::new(AtomicU16::new(500));
    let (hook_url, srv) = rt.block_on(spawn_toggle_webhook(code.clone()));

    let node = ControllerNode::start(cfg.clone())?;
    let (admin, ap, api) = (
        mk_admin(seeds.clone(), &init)?,
        peer(PeerRole::CliAdmin, "bootstrap-admin"),
        ApiCaller::new(&node),
    );

    // 1. Hooks CRUD + secret masking + 500 -> DLQ -> 200 -> replay + Quotas/ILM/Schedules + Outbox + SSE.
    let hreq = de(&format!(
        r#"{{"id":"ops-slack","name":"Ops","preset":"slack","url":"{hook_url}","secret":"super-secret-whsec-9876","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["io.gamja.*"],"min_severity":"info","subjects":[]}}}}"#
    ));
    assert!(
        admin
            .upsert_hook_with_loopback(&hreq, true)?
            .secret_masked
            .as_deref()
            == Some("****9876")
            && admin.list_hooks()?.len() == 1
    );
    let evt = CloudEvent::new(
        "e1",
        "ctrl/1",
        "io.gamja.hook.test",
        1_700_000_000_000,
        "ops-slack",
        EventSeverity::Warning,
        json!({"probe": true}),
    );
    let tr = api.post_json(
        &ap,
        "/v1/ctrl/hooks/test",
        &json!({"hook_id": "ops-slack", "event": evt}),
    );
    let dlq = admin.list_hook_dlq()?;
    code.store(200, Ordering::SeqCst);
    assert!(
        tr.status == 200
            && serde_json::from_slice::<HookDeliveryRecord>(&tr.body)
                .unwrap()
                .status
                == HookDeliveryStatus::DeadLetter
            && dlq.len() == 1
            && admin.replay_hook_dlq(&dlq[0].entry_id)?.status == HookDeliveryStatus::Delivered
            && admin.list_hook_dlq()?.is_empty()
    );

    admin.upsert_tenant_quota(&de(r#"{"tenant_id":"acme","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000000,"warn_at_pct":80}"#))?;
    admin.upsert_ilm_policy(&de(r#"{"policy_id":"logs-cold","dataset":"logs","rules":[{"id":"r1","prefix":"2025/","action":{"action":"transition_cold","after_days":30},"enabled":true}],"updated_at_ms":0}"#))?;
    admin.upsert_snapshot_schedule(&de(r#"{"schedule_id":"nightly","dataset":"logs","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true,"last_run_ms":null}"#))?;
    let (outbox, sse) = (
        admin.list_outbox_events(0, 64)?,
        api.call(&ap, "/v1/events/stream?since_seq=0", vec![]),
    );
    let stxt = String::from_utf8(sse.body).unwrap();
    assert!(
        outbox
            .iter()
            .any(|r| r.event.event_type == "io.gamja.quota.updated")
            && admin
                .replay_outbox(&OutboxReplayRequest {
                    from_seq: 1,
                    to_seq: None,
                    hook_id: Some("ops-slack".into()),
                    limit: 16
                })?
                .len()
                == outbox.len()
            && sse.status == 200
            && sse.content_type == "text/event-stream"
            && stxt.contains("id: 1\n")
            && stxt.contains("event: io.gamja.quota.updated\n")
            && stxt.contains(": keepalive\n\n")
    );
    admin.delete_hook("ops-slack")?;
    assert!(admin.list_hooks()?.is_empty());

    // 2. Enroll agents -> telemetry/doctor/preflight/topology + rolling upgrade ClusterFeatureGate.
    let live = EnrolledMockAgent::start(
        &admin,
        &seeds,
        MockAgentAdmin::new(replica_id(20), "agent-audit-1", "127.0.0.1:7000"),
    )?;
    live.heartbeat()?;
    let mut rack_agents = Vec::new();
    for (idx, (name, rack)) in [
        ("node-a-1", "rack-drain"),
        ("node-a-2", "rack-drain"),
        ("node-b-1", "rack-b"),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, _, cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, name)?;
        let mut st = sample_agent_status(
            replica_id((30 + idx) as u8),
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            if idx == 0 {
                ReplicaRole::Primary
            } else {
                ReplicaRole::Follower
            },
            NodeState::Active,
        );
        (st.rack, st.version) = (rack.into(), "0.1.0".into());
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
        rack_agents.push((cli, st));
    }
    let (pre, plan) = (admin.preflight_report()?, admin.upgrade_plan("0.2.0")?);
    assert!(
        admin.cluster_telemetry(RollupWindow::OneMin)?.healthy_nodes == 4
            && !admin.doctor_report()?.checks.is_empty()
            && pre.ready
            && pre.limits.is_some()
            && admin.topology_plan()?.total_nodes == 4
            && plan.can_proceed
            && !admin.upgrade_verify("0.2.0")?.verified
    );

    let mut lst = live.mock.status()?;
    lst.version = "0.2.0".into();
    live.ctrl.heartbeat(&sample_heartbeat(lst))?;
    for (cli, st) in &mut rack_agents {
        st.version = "0.2.0".into();
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
    }
    let post = admin.upgrade_verify("0.2.0")?;
    assert!(
        post.verified
            && post.feature_gate.min_node_version == "0.2.0"
            && post.feature_gate.active_features == post.feature_gate.supported_features
    );

    // 3. AdminOps validation + GC, Cordon, ScrubIops, Throttle, DrainRack + paginated BLAKE3 audit chain.
    assert!(
        exec_j(&admin, r#"{"actor":"ai","confirmation_digest":"s","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":50}}"#).is_err()
            && exec_j(&admin, r#"{"actor":"ai","confirmation_digest":"t","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":2000}}"#).is_err()
            && matches!(exec_j(&admin, r#"{"actor":"ai","confirmation_digest":"m","op":{"kind":"drain_rack","rack_id":"rack-missing","reason":"x"}}"#), Err(Error::NotFound))
    );
    let gc = exec_j(
        &admin,
        r#"{"actor":"sre-alice","confirmation_digest":"c-gc","op":{"kind":"trigger_online_gc","target_node_id":"agent-audit-1","request":{"mark_timeout_ms":5000,"dry_run":false}}}"#,
    )?;
    let cor = exec_j(
        &admin,
        r#"{"actor":"sre-alice","confirmation_digest":"c-cor","op":{"kind":"set_node_state","target_node_id":"agent-audit-1","request":{"state":"cordoned","reason":"k"}}}"#,
    )?;
    let scr = exec_j(
        &admin,
        r#"{"actor":"decision-ai:native","confirmation_digest":"sha256:scrub-2500","op":{"kind":"adjust_scrub_iops","target_node_id":"node-a-1","iops_limit":2500}}"#,
    )?;
    let thr = exec_j(
        &admin,
        r#"{"actor":"decision-ai:native","confirmation_digest":"sha256:throttle-250","op":{"kind":"set_rebalance_throttle","target":"rack-drain","mbps":250}}"#,
    )?;
    let drn = exec_j(
        &admin,
        r#"{"actor":"decision-ai:openrouter:test","confirmation_digest":"sha256:drain-rack","op":{"kind":"drain_rack","rack_id":"rack-drain","reason":"PDU"}}"#,
    )?;
    let dp: Value = de(drn.payload_json.as_deref().unwrap());
    let hb = rack_agents[0]
        .0
        .heartbeat(&sample_heartbeat(rack_agents[0].1.clone()))?;
    let lim = admin.get_runtime_limits()?;
    assert!(
        gc.ok
            && cor.ok
            && cor.audit_seq > gc.audit_seq
            && scr.ok
            && thr.ok
            && drn.ok
            && dp["count"] == 2
            && hb.desired_state == Some(NodeState::Draining)
            && lim.scrub_iops_limits[0].iops_limit == 2_500
            && lim.rebalance_throttles[0].mbps == 250
    );

    let p1 = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 2,
    })?;
    let p2 = admin.list_audit(&AuditListRequest {
        after_seq: p1.entries.last().unwrap().seq,
        limit: 128,
    })?;
    let mut all = p1.entries;
    all.extend(p2.entries);
    verify_audit_chain(&all, Some([0; 32]))?;
    let snap = admin.cluster_snapshot()?;
    assert!(
        p1.has_more
            && snap.audit_head_seq == all.last().unwrap().seq
            && snap.audit_head_hash == all.last().unwrap().entry_hash
            && all.iter().any(|e| e.action == "scrub_iops_set"
                && e.confirmation_digest.as_deref() == Some("sha256:scrub-2500"))
            && all
                .iter()
                .any(|e| e.action == "rack_drain" && e.actor == "decision-ai:openrouter:test")
            && node.store().verify_full_audit_chain()? == all.len()
    );

    // 4. Restart preserves limits, draining states, quotas/ILM/schedules/outbox, feature gate, and audit chain.
    drop((api, live));
    node.shutdown()?;
    {
        let ro = ControllerStore::open(&state_dir, gid, rid)?;
        assert!(
            ro.get_scrub_iops_limit("node-a-1").unwrap().iops_limit == 2_500
                && ro.get_rebalance_throttle("rack-drain").unwrap().mbps == 250
                && ro.verify_full_audit_chain()? == all.len()
        );
    }
    let restarted = ControllerNode::start(cfg)?;
    let rcli = mk_admin(seeds, &init)?;
    assert!(
        rcli.cluster_snapshot()?
            .agents
            .iter()
            .filter(|a| a.rack == "rack-drain" && a.node_state == NodeState::Draining)
            .count()
            == 2
            && rcli.list_tenant_quotas()?.len() == 1
            && rcli.list_ilm_policies()?.len() == 1
            && rcli.list_snapshot_schedules()?.len() == 1
            && rcli
                .list_outbox_events(0, 64)?
                .iter()
                .any(|e| e.event.event_type == "io.gamja.upgrade.feature_gate_activated")
            && rcli.upgrade_plan("0.2.0")?.feature_gate.min_node_version == "0.2.0"
    );
    restarted.shutdown()?;

    // 5. On-disk tamper of audit entry #2 -> Error::Corruption fail-closed.
    {
        let db = Database::raw(
            Arc::new(Store::new(
                Group::open(&[state_dir.join("controller.img")])?,
                Limits::default(),
            )?),
            NAMESPACE,
        )?;
        let tx = db.begin_write()?;
        {
            let mut tbl = tx.open_table(TableDefinition::<&[u8], &[u8]>::new("audit_log"))?;
            let k2 = 2u64.to_be_bytes();
            let mut e: AuditEntry =
                serde_json::from_slice(tbl.get(k2.as_slice())?.unwrap().value()).unwrap();
            e.detail = "TAMPERED".into();
            tbl.insert(k2.as_slice(), serde_json::to_vec(&e).unwrap().as_slice())?;
        }
        tx.commit()?;
    }
    let tampered = ControllerStore::open(&state_dir, gid, rid)?;
    assert!(
        matches!(
            tampered.verify_full_audit_chain(),
            Err(Error::Corruption(_))
        ) && matches!(tampered.list_audit(0, 64), Err(Error::Corruption(_)))
    );
    srv.abort();
    Ok(())
}
