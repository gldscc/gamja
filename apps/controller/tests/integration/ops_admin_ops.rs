use super::common::{
    build_single_node_cluster, free_port, replica_id, sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, JoinTokenSpec, PeerRole, verify_audit_chain,
    },
    replication::ReplicaRole,
};
use gamja_controller::{ControllerNode, store::ControllerStore};
use model::{Error, Result};
use std::net::{Ipv4Addr, SocketAddr};
use transport::{ControllerClient, pki::JoinToken};

#[test]
fn admin_ops_adjust_scrub_iops_rebalance_throttle_and_drain_rack_persist_and_audit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "ops-admin-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let state_dir = cfg.state_dir.clone();
    let group_id = cfg.group_id;
    let rep_id = cfg.replica_id;
    let node = ControllerNode::start(cfg.clone())?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Register 3 agents across rack-a (2 nodes) and rack-b (1 node).
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: None,
        ttl_secs: 3600,
        max_uses: 3,
    })?;
    let tok = JoinToken::parse(&issued.token)?;

    let mut agent_clients = Vec::new();
    for (idx, (node_name, rack)) in [
        ("node-rack-a-1", "rack-a"),
        ("node-rack-a-2", "rack-a"),
        ("node-rack-b-1", "rack-b"),
    ]
    .into_iter()
    .enumerate()
    {
        let (cert, kp) = ControllerClient::enroll_with_token(
            &seeds,
            &tok,
            node_name,
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        )?;
        let ctrl = ControllerClient::connect_mtls(
            seeds.clone(),
            cert.ca_cert_pem.as_bytes(),
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
        )?;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let mut st = sample_agent_status(
            replica_id((30 + idx) as u8),
            node_name,
            addr,
            if idx == 0 {
                ReplicaRole::Primary
            } else {
                ReplicaRole::Follower
            },
            NodeState::Active,
        );
        st.rack = rack.to_owned();
        ctrl.heartbeat(&sample_heartbeat(st.clone()))?;
        agent_clients.push((ctrl, st));
    }

    // 1. Out-of-bounds validation checks.
    assert!(
        admin
            .admin_execute(&AdminOpRequest {
                actor: "decision-ai:native".into(),
                confirmation_digest: "invalid-scrub".into(),
                op: AdminOpKind::AdjustScrubIops {
                    target_node_id: "node-rack-a-1".into(),
                    iops_limit: 50,
                },
            })
            .is_err()
    );
    assert!(
        admin
            .admin_execute(&AdminOpRequest {
                actor: "decision-ai:native".into(),
                confirmation_digest: "invalid-throttle".into(),
                op: AdminOpKind::SetRebalanceThrottle {
                    target: "rack-a".into(),
                    mbps: 2_000,
                },
            })
            .is_err()
    );
    let empty_rack_err = admin.admin_execute(&AdminOpRequest {
        actor: "decision-ai:openrouter:test-model".into(),
        confirmation_digest: "drain-missing-rack".into(),
        op: AdminOpKind::DrainRack {
            rack_id: "rack-missing".into(),
            reason: "no agents here".into(),
        },
    });
    assert!(matches!(empty_rack_err, Err(Error::NotFound)));

    // 2. AdjustScrubIops
    let scrub_reply = admin.admin_execute(&AdminOpRequest {
        actor: "decision-ai:native".into(),
        confirmation_digest: "sha256:scrub-2500".into(),
        op: AdminOpKind::AdjustScrubIops {
            target_node_id: "node-rack-a-1".into(),
            iops_limit: 2_500,
        },
    })?;
    assert!(scrub_reply.ok);
    let scrub_payload: serde_json::Value =
        serde_json::from_str(scrub_reply.payload_json.as_deref().unwrap()).unwrap();
    assert_eq!(scrub_payload["target_node_id"], "node-rack-a-1");
    assert_eq!(scrub_payload["iops_limit"], 2_500);
    assert_eq!(
        node.store()
            .get_scrub_iops_limit("node-rack-a-1")
            .unwrap()
            .iops_limit,
        2_500
    );

    // 3. SetRebalanceThrottle
    let throttle_reply = admin.admin_execute(&AdminOpRequest {
        actor: "decision-ai:native".into(),
        confirmation_digest: "sha256:throttle-250".into(),
        op: AdminOpKind::SetRebalanceThrottle {
            target: "rack-a".into(),
            mbps: 250,
        },
    })?;
    assert!(throttle_reply.ok);
    let throttle_payload: serde_json::Value =
        serde_json::from_str(throttle_reply.payload_json.as_deref().unwrap()).unwrap();
    assert_eq!(throttle_payload["target"], "rack-a");
    assert_eq!(throttle_payload["mbps"], 250);
    assert_eq!(
        node.store().get_rebalance_throttle("rack-a").unwrap().mbps,
        250
    );

    // 4. DrainRack atomically transitions all agents in rack-a to Draining, leaving rack-b Active.
    let drain_reply = admin.admin_execute(&AdminOpRequest {
        actor: "decision-ai:openrouter:test-model".into(),
        confirmation_digest: "sha256:drain-rack-a".into(),
        op: AdminOpKind::DrainRack {
            rack_id: "rack-a".into(),
            reason: "PDU maintenance".into(),
        },
    })?;
    assert!(drain_reply.ok);
    let drain_payload: serde_json::Value =
        serde_json::from_str(drain_reply.payload_json.as_deref().unwrap()).unwrap();
    assert_eq!(drain_payload["rack_id"], "rack-a");
    assert_eq!(drain_payload["count"], 2);

    let snap = admin.cluster_snapshot()?;
    for agent in &snap.agents {
        if agent.rack == "rack-a" {
            assert_eq!(agent.node_state, NodeState::Draining);
        } else {
            assert_eq!(agent.node_state, NodeState::Active);
        }
    }

    // Heartbeat reply from drained node propagates desired_state = Some(NodeState::Draining).
    let hb_reply = agent_clients[0]
        .0
        .heartbeat(&sample_heartbeat(agent_clients[0].1.clone()))?;
    assert_eq!(hb_reply.desired_state, Some(NodeState::Draining));

    // Runtime limits endpoint returns persisted overrides over mTLS.
    let limits = admin.get_runtime_limits()?;
    assert_eq!(limits.scrub_iops_limits.len(), 1);
    assert_eq!(limits.scrub_iops_limits[0].iops_limit, 2_500);
    assert_eq!(limits.rebalance_throttles.len(), 1);
    assert_eq!(limits.rebalance_throttles[0].mbps, 250);

    // Verify BLAKE3 audit log chain & action entries.
    let audit_page = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 64,
    })?;
    verify_audit_chain(&audit_page.entries, Some([0; 32]))?;
    assert!(
        audit_page
            .entries
            .iter()
            .any(|e| e.action == "scrub_iops_set"
                && e.confirmation_digest.as_deref() == Some("sha256:scrub-2500"))
    );
    assert!(
        audit_page
            .entries
            .iter()
            .any(|e| e.action == "rebalance_throttle_set"
                && e.confirmation_digest.as_deref() == Some("sha256:throttle-250"))
    );
    assert!(audit_page.entries.iter().any(|e| {
        e.action == "rack_drain"
            && e.actor == "decision-ai:openrouter:test-model"
            && e.confirmation_digest.as_deref() == Some("sha256:drain-rack-a")
    }));
    assert_eq!(
        node.store().verify_full_audit_chain()?,
        audit_page.entries.len()
    );

    // 5. Shutdown, reopen store, and restart node -> state & limits survive restart!
    node.shutdown()?;
    {
        let reopened = ControllerStore::open(&state_dir, group_id, rep_id)?;
        assert_eq!(
            reopened
                .get_scrub_iops_limit("node-rack-a-1")
                .unwrap()
                .iops_limit,
            2_500
        );
        assert_eq!(reopened.get_rebalance_throttle("rack-a").unwrap().mbps, 250);
        assert_eq!(
            reopened.verify_full_audit_chain()?,
            audit_page.entries.len()
        );
    }

    let restarted = ControllerNode::start(cfg)?;
    let restarted_limits = admin.get_runtime_limits()?;
    assert_eq!(restarted_limits.scrub_iops_limits[0].iops_limit, 2_500);
    assert_eq!(restarted_limits.rebalance_throttles[0].mbps, 250);
    let restarted_snap = admin.cluster_snapshot()?;
    assert_eq!(
        restarted_snap
            .agents
            .iter()
            .filter(|a| a.rack == "rack-a" && a.node_state == NodeState::Draining)
            .count(),
        2
    );
    restarted.shutdown()?;
    Ok(())
}
