use super::common::{
    ApiCaller, build_single_node_cluster, enroll_peer, mk_admin, peer, replica_id,
    sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{
        AggregatedLivenessReport, CTRL_BINARY_CONTENT_TYPE, DiscoverRequest, HeartbeatBatchRequest,
        HeartbeatItem, NodeDescriptor, PeerRole, ReplicaGroupRecord, WatchTopologyDeltaRequest,
        binary_codec,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaRole},
};
use gamja_controller::{ControllerNode, store::ControllerCommand};
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, TlsMode};

fn make_descriptor(idx: u8) -> NodeDescriptor {
    NodeDescriptor {
        group_id: None,
        node_id: format!("batch-node-{idx:02}"),
        pool_id: "pool-batch".into(),
        rack: format!("rack-{}", idx % 4),
        rpc_addr: format!("127.0.0.1:{}", 28_000 + u16::from(idx)),
        metrics_addr: Some(format!("127.0.0.1:{}", 29_000 + u16::from(idx))),
        zone: Some("zone-a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels: Default::default(),
        primary_affinity: Some(100),
    }
}

fn make_batch_item(idx: u8, attach_descriptor: bool) -> HeartbeatItem {
    let desc = make_descriptor(idx);
    let hash = desc.descriptor_hash().unwrap();
    HeartbeatItem {
        replica_id: replica_id(100 + idx),
        descriptor_hash: hash,
        descriptor: attach_descriptor.then_some(desc),
        node_state: NodeState::Active,
        role: ReplicaRole::Standalone,
        last_term: 1,
        durable_order: 42 + u64::from(idx),
        in_flight_maintenance: 0,
        capacity_bytes: 1_000_000_000,
        committed_bytes: 100_000,
        memory_used_bytes: 64 * 1024 * 1024,
        memory_budget_bytes: 512 * 1024 * 1024,
    }
}

#[test]
fn binary_heartbeat_single_batch_and_missing_descriptor_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-hb-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-k1")?;

    // K = 1 single-node binary heartbeat via ControllerClient::heartbeat wrapper.
    let st = sample_agent_status(
        replica_id(1),
        "agent-k1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_101)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    let single_reply = agent_cli.heartbeat(&sample_heartbeat(st))?;
    assert!(single_reply.revision > 0);
    assert!(single_reply.server_time_ms > 0);

    // K = 16 batch heartbeat with attached descriptors -> caches all 16 descriptors.
    let batch_with_desc = HeartbeatBatchRequest {
        entries: (0..16).map(|i| make_batch_item(i, true)).collect(),
    };
    let batch_reply = agent_cli.heartbeat_batch(&batch_with_desc)?;
    assert!(batch_reply.missing_descriptors.is_empty());
    assert!(batch_reply.revision > single_reply.revision);

    // Steady-state K = 16 batch omitting descriptors -> 0 missing_descriptors (all cache hits).
    let batch_hash_only = HeartbeatBatchRequest {
        entries: (0..16).map(|i| make_batch_item(i, false)).collect(),
    };
    let steady_reply = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert!(steady_reply.missing_descriptors.is_empty());
    assert_eq!(steady_reply.revision, batch_reply.revision);

    // Restart controller (cold descriptor cache) -> hash-only batch returns all 16 missing_descriptors.
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let cold_reply = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert_eq!(cold_reply.missing_descriptors.len(), 16);
    for i in 0..16u8 {
        assert!(
            cold_reply
                .missing_descriptors
                .contains(&replica_id(100 + i))
        );
    }

    // Re-send with descriptors -> recovers cleanly, subsequent hash-only tick has 0 missing.
    let recovered = agent_cli.heartbeat_batch(&batch_with_desc)?;
    assert!(recovered.missing_descriptors.is_empty());
    let post_recover_steady = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert!(post_recover_steady.missing_descriptors.is_empty());

    // External JSON snapshot endpoint remains functional.
    let snap = admin.cluster_snapshot()?;
    assert!(snap.agents.len() >= 17);

    restarted.shutdown()
}

#[test]
fn binary_watch_delta_snapshot_hash_noop_size_and_overflow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-watch-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "watch-n1")?;

    // Seed an agent and a replica group so full_snapshot carries replica_groups.
    let st = sample_agent_status(
        replica_id(11),
        "watch-n1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_211)),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    let _ = agent_cli.heartbeat(&sample_heartbeat(st))?;
    let grp_id = ReplicaGroupId([0xAB; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp_id,
                leader_replica: replica_id(11),
                term: AuthorityTerm(1),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;

    // 1. Initial sync (since_revision = 0) -> full_snapshot with replica_groups populated.
    let initial = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let full = initial
        .full_snapshot
        .as_ref()
        .expect("initial sync must return full_snapshot");
    assert!(
        full.replica_groups.iter().any(|g| g.group_id == grp_id),
        "ClusterMapEpoch.replica_groups must be populated on initial sync"
    );
    let rev1 = initial.revision;

    // 2. Unchanged long-poll timeout -> delta: None, full_snapshot: None, wire frame <= 80 bytes.
    let unchanged = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 30,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert!(unchanged.delta.is_none());
    assert!(unchanged.full_snapshot.is_none());
    assert_eq!(unchanged.revision, rev1);

    // Measure raw binary wire bytes returned by the handler on unchanged poll.
    let api = ApiCaller::new(&node);
    let raw_req = binary_codec::encode_watch_topology_delta_request(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let raw_resp = api.call_binary(
        &peer(PeerRole::Agent, "watch-n1"),
        "/v1/ctrl/watch-delta",
        raw_req,
    );
    assert_eq!(raw_resp.status, 200);
    assert_eq!(raw_resp.content_type, CTRL_BINARY_CONTENT_TYPE);
    assert!(
        raw_resp.body.len() <= 80,
        "unchanged watch-delta binary reply must be <= 80 bytes, got {}",
        raw_resp.body.len()
    );

    // 3. Incremental delta after topology mutation -> non-zero verified BLAKE3 delta_hash.
    let grp2 = ReplicaGroupId([0xCD; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp2,
                leader_replica: replica_id(11),
                term: AuthorityTerm(2),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;
    let inc = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert!(inc.full_snapshot.is_none());
    let delta = inc.delta.as_ref().expect("expected incremental delta");
    assert!(!delta.requires_full_resync);
    assert_ne!(delta.delta_hash, [0u8; 32]);
    delta.verify_delta_hash()?;
    assert!(delta.upserted_groups.iter().any(|g| g.group_id == grp2));

    // 4. Ring-overflow resync -> requires_full_resync = true + full_snapshot with replica_groups.
    node.store().set_max_delta_ring(1)?;
    let grp3 = ReplicaGroupId([0xEF; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp3,
                leader_replica: replica_id(11),
                term: AuthorityTerm(3),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;
    let overflow = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let ov_delta = overflow.delta.as_ref().expect("overflow delta");
    assert!(ov_delta.requires_full_resync);
    assert_ne!(ov_delta.delta_hash, [0u8; 32]);
    ov_delta.verify_delta_hash()?;
    let ov_full = overflow
        .full_snapshot
        .as_ref()
        .expect("overflow full_snapshot");
    assert!(ov_full.replica_groups.iter().any(|g| g.group_id == grp3));

    // 5. Liveness-delta binary roundtrip over mTLS (seed 33 nodes so watch-n1 has tree children).
    let batch = HeartbeatBatchRequest {
        entries: (0..33u8).map(|i| make_batch_item(i, true)).collect(),
    };
    let _ = agent_cli.heartbeat_batch(&batch)?;
    let (_, _, root_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "batch-node-00")?;
    let pos = root_cli.tree_position(None)?;
    let child = pos
        .position
        .as_ref()
        .expect("tree position")
        .children_node_ids
        .first()
        .expect("batch-node-00 must have at least one tree child with 34 nodes")
        .clone();
    let live_reply = root_cli.report_liveness_delta(&AggregatedLivenessReport {
        reported_at_ms: 10_000,
        dead_nodes: vec![],
        alive_nodes: vec![child],
        degraded_nodes: vec![],
    })?;
    assert_eq!(live_reply.accepted_alive, 1);

    node.shutdown()
}

#[test]
fn hot_path_routes_reject_json_fail_closed_while_json_routes_work() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-reject-json")?;
    let origin = cfg.advertise_addr.clone();
    let seeds = vec![origin.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (agent_cert, agent_kp, _) = enroll_peer(&admin, &seeds, PeerRole::Agent, "reject-agent")?;

    // Build a raw mTLS HTTP client to send application/json to the 3 hard-cut binary routes.
    let tls = pki::tls::client(
        init.ca_cert_pem.as_bytes(),
        agent_cert.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
    )?;
    let http = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(tls.http_config),
        https_only: true,
        ..HttpClientConfig::default()
    })
    .expect("http client");

    for path in [
        "/v1/ctrl/heartbeat",
        "/v1/ctrl/watch-delta",
        "/v1/ctrl/liveness-delta",
    ] {
        let req = HttpRequest::post(format!("{origin}{path}"))
            .header("content-type", "application/json")
            .expect("header")
            .body(b"{}".as_slice());
        let resp = http.send_blocking(req).expect("http request");
        assert!(
            matches!(resp.status.as_u16(), 400 | 415),
            "route {path} must reject application/json fail-closed with 400/415, got {}",
            resp.status.as_u16()
        );
    }

    // Defense-in-depth: direct handler invocation with application/json also fails closed (415).
    let api = ApiCaller::new(&node);
    let agent_peer = peer(PeerRole::Agent, "reject-agent");
    for path in [
        "/v1/ctrl/heartbeat",
        "/v1/ctrl/watch-delta",
        "/v1/ctrl/liveness-delta",
    ] {
        let resp = api.post(&agent_peer, path, "{}");
        assert_eq!(
            resp.status, 415,
            "direct handler for {path} must return 415"
        );
    }

    // External/admin JSON endpoints remain 100% functional.
    let disc = admin.discover(&DiscoverRequest::default())?;
    assert!(!disc.leader_addr.is_empty());
    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.cluster_id, "bin-reject-json");

    node.shutdown()
}
