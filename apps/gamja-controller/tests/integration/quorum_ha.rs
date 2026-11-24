use super::common::{
    build_three_node_cluster, http_get_plain, replica_id, sample_agent_status, wait_for_leader,
};
use contracts::{
    agent::NodeState,
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, DiscoverRequest, HeartbeatRequest,
        JoinTokenSpec, PeerRole, verify_audit_chain,
    },
    replication::ReplicaRole,
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient,
    control::{Owner, Placement},
    pki::{JoinToken, cert_pem_sha256_pin, extract_peer_principal_from_pem},
};

#[test]
fn three_node_quorum_failover_under_3s_and_two_down_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (configs, init) = build_three_node_cluster(dir.path(), "ha-quorum-cluster")?;
    let all_seeds: Vec<String> = configs.iter().map(|c| c.advertise_addr.clone()).collect();

    let mut nodes: Vec<Option<ControllerNode>> = configs
        .iter()
        .cloned()
        .map(|cfg| Ok(Some(ControllerNode::start(cfg)?)))
        .collect::<Result<Vec<_>>>()?;

    let leader_idx = wait_for_leader(&nodes, Duration::from_secs(5))
        .expect("3-node ensemble must elect an initial leader");
    let follower_idx = (leader_idx + 1) % 3;

    // Pass FOLLOWER seed first so we prove transparent 421 LeaderRedirect following!
    let follower_first_seeds = vec![
        all_seeds[follower_idx].clone(),
        all_seeds[(follower_idx + 1) % 3].clone(),
        all_seeds[(follower_idx + 2) % 3].clone(),
    ];
    let admin = ControllerClient::connect_mtls(
        follower_first_seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Check :9090 probes & Prometheus metrics on the elected leader.
    let leader_metrics = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .metrics_address()
        .expect("leader metrics bind");
    let (ready_code, _) = http_get_plain(leader_metrics, "/readyz");
    assert_eq!(ready_code, 200);
    let (metrics_code, metrics_body) = http_get_plain(leader_metrics, "/metrics");
    assert_eq!(metrics_code, 200);
    assert!(metrics_body.contains("gamja_rpc_requests_total"));

    // 1. Issue a one-time join token for agent-ha-1 via follower redirect.
    let issued_1 = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-ha-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let parsed_tok_1 = JoinToken::parse(&issued_1.token)?;
    assert_eq!(parsed_tok_1.ca_sha256_pin, init.ca_sha256_pin);

    // 2. Enroll agent-ha-1 starting against FOLLOWER seed (exercises pinned-CA + LeaderRedirect).
    let (enroll_1, kp_1) = ControllerClient::enroll_with_token(
        &follower_first_seeds,
        &parsed_tok_1,
        "agent-ha-1",
        vec!["agent-ha-1.gamja.local".into()],
        vec!["127.0.0.1".into()],
    )?;
    assert_eq!(
        cert_pem_sha256_pin(enroll_1.ca_cert_pem.as_bytes())?,
        init.ca_sha256_pin
    );
    let principal_1 = extract_peer_principal_from_pem(enroll_1.cert_pem.as_bytes())?;
    assert_eq!(principal_1.role, PeerRole::Agent);
    assert_eq!(principal_1.node_id, "agent-ha-1");

    // 3. Heartbeat agent-ha-1 into quorum topology.
    let agent_client = ControllerClient::connect_mtls(
        follower_first_seeds.clone(),
        enroll_1.ca_cert_pem.as_bytes(),
        enroll_1.cert_pem.as_bytes(),
        kp_1.key_pem.as_bytes(),
    )?;
    let agent_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17001));
    agent_client.heartbeat(&HeartbeatRequest {
        status: sample_agent_status(
            replica_id(10),
            "agent-ha-1",
            agent_addr,
            ReplicaRole::Primary,
            NodeState::Active,
        ),
    })?;

    // 4. Register placement owner + placement binding.
    let placement = Placement {
        gateway_pool: [0x11; 16],
        shard: 1,
        owner: Owner {
            pool: [0x22; 16],
            address: agent_addr,
            epoch: 1,
            dataset: 23,
            start: "m".into(),
            end: None,
        },
    };
    admin.register_owner(&placement.owner)?;
    admin.create_placement(&placement)?;
    admin.authorize_placement(&placement)?;

    // 5. Execute guarded audited admin op.
    let admin_reply = admin.admin_execute(&AdminOpRequest {
        actor: "ops@example.com".into(),
        confirmation_digest: "sha256:pre-failover-op-01".into(),
        op: AdminOpKind::IssueJoinToken(JoinTokenSpec {
            role: PeerRole::Console,
            node_hint: Some("console-1".into()),
            ttl_secs: 600,
            max_uses: 1,
        }),
    })?;
    assert!(admin_reply.ok);
    let pre_failover_audit = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    assert!(pre_failover_audit.head_seq >= 5);
    verify_audit_chain(&pre_failover_audit.entries, Some([0; 32]))?;

    // =========================================================================
    // FAILOVER TEST: Kill the active Leader -> remaining 2-of-3 elect new leader in < 3s!
    // =========================================================================
    let kill_start = Instant::now();
    let killed = nodes[leader_idx].take().unwrap();
    drop(killed);

    let new_leader_idx = wait_for_leader(&nodes, Duration::from_secs(3))
        .expect("remaining 2-of-3 controllers must elect a new leader in < 3s");
    let failover_elapsed = kill_start.elapsed();
    assert_ne!(new_leader_idx, leader_idx);
    assert!(
        failover_elapsed < Duration::from_secs(3),
        "leader failover took {:?} (must be < 3s)",
        failover_elapsed
    );

    // Zero loss of CA, token replay protection, topology, placement, or audit chain!
    // A. Replay of already-consumed one-time token MUST STILL FAIL CLOSED (409 Conflict).
    let replay_err = ControllerClient::enroll_with_token(
        &all_seeds,
        &parsed_tok_1,
        "agent-ha-1",
        vec![],
        vec!["127.0.0.1".into()],
    )
    .expect_err("consumed one-time token must remain rejected after leader failover");
    assert!(
        matches!(replay_err, Error::Conflict(_)),
        "got {replay_err:?}"
    );

    // B. New leader issues a fresh join token under the EXACT SAME Root CA with higher serial.
    let issued_2 = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-ha-2".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let parsed_tok_2 = JoinToken::parse(&issued_2.token)?;
    assert_eq!(parsed_tok_2.ca_sha256_pin, init.ca_sha256_pin);
    let (enroll_2, _) = ControllerClient::enroll_with_token(
        &all_seeds,
        &parsed_tok_2,
        "agent-ha-2",
        vec![],
        vec!["127.0.0.1".into()],
    )?;
    assert!(
        enroll_2.serial > enroll_1.serial,
        "serial must strictly advance across leader failover ({} <= {})",
        enroll_2.serial,
        enroll_1.serial
    );
    assert_eq!(enroll_2.ca_cert_pem, enroll_1.ca_cert_pem);

    // C. Topology & placement persisted intact on new leader.
    let discovered = admin.discover(&DiscoverRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
    })?;
    assert_eq!(discovered.agents.len(), 1);
    assert_eq!(discovered.agents[0].node_id, "agent-ha-1");
    admin.authorize_placement(&placement)?;

    // D. Audit log chain spans pre-failover and post-failover entries with ZERO breaks!
    let post_failover_audit = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    assert!(post_failover_audit.head_seq > pre_failover_audit.head_seq);
    verify_audit_chain(&post_failover_audit.entries, Some([0; 32]))?;

    // =========================================================================
    // QUORUM LOSS TEST: Kill 2nd controller -> remaining 1-of-3 MUST FAIL CLOSED (503)!
    // =========================================================================
    let survivor_idx = (0..3)
        .find(|&i| i != leader_idx && i != new_leader_idx)
        .unwrap();
    let killed_2 = nodes[new_leader_idx].take().unwrap();
    drop(killed_2);

    admin.with_timeout(Duration::from_millis(800))?;
    let no_quorum_err = admin
        .issue_join_token(&JoinTokenSpec {
            role: PeerRole::GatewayS3,
            node_hint: None,
            ttl_secs: 600,
            max_uses: 1,
        })
        .expect_err("1-of-3 survivor must fail closed when quorum is lost");
    assert!(
        matches!(
            no_quorum_err,
            Error::ResourceExhausted(_) | Error::OutcomeUnknown(_)
        ),
        "expected 503 ResourceExhausted/OutcomeUnknown, got {no_quorum_err:?}"
    );

    // Wait for surviving node's quorum lease to expire -> /readyz must return 503!
    let survivor_metrics = nodes[survivor_idx]
        .as_ref()
        .unwrap()
        .metrics_address()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut saw_503 = false;
    while Instant::now() < deadline {
        let (code, _) = http_get_plain(survivor_metrics, "/readyz");
        if code == 503 {
            saw_503 = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        saw_503,
        "quorum-less controller /readyz must fail closed with 503"
    );

    // =========================================================================
    // RECOVERY TEST: Restart original killed leader -> 2-of-3 regains quorum & catches up!
    // =========================================================================
    nodes[leader_idx] = Some(ControllerNode::start(configs[leader_idx].clone())?);
    let recovered_leader = wait_for_leader(&nodes, Duration::from_secs(5))
        .expect("restarting 2nd node must restore 2-of-3 quorum");
    let _ = recovered_leader;
    admin.with_timeout(Duration::from_secs(5))?;
    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.agents.len(), 1);
    assert_eq!(snap.quorum_size, 2);
    let final_audit = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    verify_audit_chain(&final_audit.entries, Some([0; 32]))?;

    for slot in nodes.into_iter().flatten() {
        slot.shutdown()?;
    }
    Ok(())
}
