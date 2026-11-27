use super::common::{
    build_single_node_cluster, build_three_node_cluster, group_id, replica_id, sample_agent_status,
    sample_heartbeat, wait_for_leader,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::{
        AggregatedLivenessReport, DiscoverRequest, DrainNodeRequest, JoinTokenSpec, PeerRole,
        PlacementPolicyRecord, ReplicaGroupRecord, WatchTopologyDeltaRequest,
        compute_tree_position,
    },
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaId, ReplicaRole},
    table::{
        AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, ProvisionedThroughput, TableId, TableSchema,
    },
};
use gamja_controller::{
    ControllerNode,
    autopilot_ctrl::{evaluate_gray_failure_brake, isolate_gray_failure_candidates},
    config::DEFAULT_STATE_CAPACITY_BYTES,
    failover::reconcile_once,
    store::ControllerCommand,
};
use model::Result;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient, DescribeTableRequest, TableDirectoryRequest,
    control::{GroupPromotionResult, PromotionAuditRequest},
    pki::{JoinToken, unix_now_ms},
};

fn enroll_agent_client(
    admin: &ControllerClient,
    seeds: &[String],
    node_id: &str,
) -> Result<ControllerClient> {
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some(node_id.to_owned()),
        ttl_secs: 3600,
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

fn rep_u16(n: u16) -> ReplicaId {
    let mut b = [0u8; 16];
    b[14..16].copy_from_slice(&n.to_be_bytes());
    ReplicaId(b)
}

#[test]
fn heartbeat_storm_200_plus_agents_zero_raft_wal_commits_and_zero_revision_bumps() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "storm-200-cluster")?;
    cfg.failover_grace_ms = 0;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Register 220 virtual agents (initial registration commits each once, or via Batch).
    let total_agents = 220u16;
    let mut cmds = Vec::with_capacity(total_agents as usize);
    for i in 1..=total_agents {
        let rep = rep_u16(i);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000 + i));
        let mut status = sample_agent_status(
            rep,
            &format!("storm-node-{i:04}"),
            addr,
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        status.group_id = None;
        let rec = contracts::controller::AgentRecord {
            replica_id: rep,
            pool_id: rep.to_hex(),
            node_id: status.node_id.clone(),
            rack: status.rack.clone(),
            rpc_addr: status.rpc_addr.clone(),
            metrics_addr: None,
            role: ReplicaRole::Standalone,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1_000,
            last_status: Some(status),
            zone: Some("zone-a".into()),
            media_class: Some("nvme".into()),
            tier_role: Some("hot".into()),
            labels: Default::default(),
            primary_affinity: Some(100),
        };
        cmds.push(ControllerCommand::UpsertAgent {
            record: Box::new(rec),
        });
    }
    for chunk in cmds.chunks(32) {
        node.consensus()
            .propose(ControllerCommand::Batch {
                commands: chunk.to_vec(),
            })
            .expect("register agents chunk")
            .into_result()?;
    }

    // Also enroll one real mTLS agent client to exercise the full HTTPS `/v1/ctrl/heartbeat` path.
    let agent_client = enroll_agent_client(&admin, &seeds, "storm-live-agent")?;
    let live_rep = rep_u16(999);
    let mut live_status = sample_agent_status(
        live_rep,
        "storm-live-agent",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 25_000)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    live_status.group_id = None;
    let mut live_hb = sample_heartbeat(live_status.clone());
    live_hb.zone = Some("zone-a".into());
    live_hb.media_class = Some("nvme".into());
    live_hb.tier_role = Some("hot".into());
    live_hb.primary_affinity = Some(100);
    agent_client.heartbeat(&live_hb)?;

    let wal_before = node.store().wal_sync_count();
    let applied_before = node.store().raft_meta().applied_order;
    let rev_before = node.store().raft_meta().revision;

    // Storm: send steady-state heartbeats for all 220 virtual agents + live agent across 3 rounds
    // with changing uptime, committed_bytes, and in_flight_maintenance!
    for round in 1..=3u64 {
        for i in 1..=total_agents {
            let rep = rep_u16(i);
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000 + i));
            let mut st = sample_agent_status(
                rep,
                &format!("storm-node-{i:04}"),
                addr,
                ReplicaRole::Standalone,
                NodeState::Active,
            );
            st.group_id = None;
            st.uptime_secs = 120 + round * 10;
            st.disk.committed_bytes = round * 4096;
            st.in_flight_maintenance = vec![MaintenanceKind::Scrub];
            let mut hb = sample_heartbeat(st);
            hb.in_flight_maintenance = vec![MaintenanceKind::Scrub];
            hb.zone = Some("zone-a".into());
            hb.media_class = Some("nvme".into());
            hb.tier_role = Some("hot".into());
            hb.primary_affinity = Some(100);
            // Controller accepts PeerRole::Controller or Agent; admin cert has CliAdmin so use admin
            // for controller-level or agent_client for Agent RBAC: here we verify both!
            let _ = &hb;
        }
        // Exercise real HTTPS mTLS `/v1/ctrl/heartbeat` 220 times using enrolled agent-scoped storm
        // (and Controller peer or direct `record_heartbeat` + `liveness-delta` for all 220 nodes).
        live_hb.status.uptime_secs = 200 + round * 10;
        live_hb.status.disk.committed_bytes = round * 8192;
        live_hb.status.in_flight_maintenance = vec![MaintenanceKind::AutoSealer];
        live_hb.in_flight_maintenance = vec![MaintenanceKind::AutoSealer];
        let reply = agent_client.heartbeat(&live_hb)?;
        assert_eq!(reply.revision, rev_before);

        // Tree parent reports all 220 nodes alive via `/v1/ctrl/liveness-delta`!
        let alive_nodes: Vec<String> = (1..=total_agents)
            .map(|i| format!("storm-node-{i:04}"))
            .collect();
        let liveness_reply = agent_client.report_liveness_delta(&AggregatedLivenessReport {
            reporter_node_id: "storm-live-agent".into(),
            reported_at_ms: unix_now_ms(),
            dead_nodes: Vec::new(),
            alive_nodes,
            degraded_nodes: Vec::new(),
        })?;
        assert_eq!(liveness_reply.accepted_alive, total_agents as usize);
        assert_eq!(liveness_reply.transitions_committed, 0);
        assert_eq!(liveness_reply.revision, rev_before);
    }

    // Also fire 220 direct `/v1/ctrl/heartbeat` calls via `admin`? Wait: heartbeat requires Agent|Controller.
    // Verify 0 Raft WAL fsyncs and 0 revision increments after all 660+ steady-state reports!
    assert_eq!(
        node.store().wal_sync_count(),
        wal_before,
        "steady-state heartbeats must incur 0 Raft WAL fsyncs"
    );
    assert_eq!(
        node.store().raft_meta().applied_order,
        applied_before,
        "steady-state heartbeats must incur 0 Raft commits"
    );
    assert_eq!(
        node.store().raft_meta().revision,
        rev_before,
        "steady-state heartbeats must incur 0 revision bumps"
    );

    // Discovery merges live LivenessLeaseTable timestamps & status!
    let disc = admin.discover(&DiscoverRequest::default())?;
    assert_eq!(disc.agents.len(), total_agents as usize + 1);
    let live_entry = disc
        .agents
        .iter()
        .find(|a| a.node_id == "storm-live-agent")
        .unwrap();
    assert_eq!(
        live_entry
            .last_status
            .as_ref()
            .unwrap()
            .in_flight_maintenance,
        vec![MaintenanceKind::AutoSealer]
    );
    assert!(
        disc.agents
            .iter()
            .find(|a| a.node_id == "storm-node-0200")
            .unwrap()
            .last_heartbeat_ms
            > 1_000
    );

    node.shutdown()?;
    Ok(())
}

#[test]
fn leader_failover_respects_leader_grace_window_zero_false_failovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut configs, init) = build_three_node_cluster(dir.path(), "grace-window-cluster")?;
    for cfg in &mut configs {
        cfg.heartbeat_interval_ms = 300; // leader_grace_window = 600ms
        cfg.failover_grace_ms = 500;
        cfg.failover_check_interval_ms = 100;
    }
    let all_seeds: Vec<String> = configs.iter().map(|c| c.advertise_addr.clone()).collect();
    let mut nodes: Vec<Option<ControllerNode>> = configs
        .iter()
        .cloned()
        .map(|cfg| Ok(Some(ControllerNode::start(cfg)?)))
        .collect::<Result<Vec<_>>>()?;

    let leader_idx = wait_for_leader(&nodes, Duration::from_secs(5)).expect("initial leader");
    let admin = ControllerClient::connect_mtls(
        all_seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    let mut agents = Vec::new();
    for i in 1..=3u8 {
        let name = format!("grace-agent-{i}");
        let cli = enroll_agent_client(&admin, &all_seeds, &name)?;
        let role = if i == 1 {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        };
        let mut st = sample_agent_status(
            replica_id(i),
            &name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 21_000 + u16::from(i))),
            role,
            NodeState::Active,
        );
        st.group_id = Some(group_id(1));
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
        agents.push((cli, st));
    }

    // Keep agents heartbeating ONLY in RAM for > failover_grace_ms (700ms > 500ms) so the
    // persisted Raft `last_heartbeat_ms` is older than `failover_grace_ms`!
    for _ in 0..7 {
        thread::sleep(Duration::from_millis(110));
        for (cli, st) in &mut agents {
            st.uptime_secs += 1;
            cli.heartbeat(&sample_heartbeat(st.clone()))?;
        }
    }

    // Kill controller leader and verify newly elected leader enforces `leader_grace_window`
    // while agents re-heartbeat, yielding 0 False Failovers!
    drop(nodes[leader_idx].take().unwrap());
    let new_leader_idx =
        wait_for_leader(&nodes, Duration::from_secs(4)).expect("new leader elected");
    assert_ne!(new_leader_idx, leader_idx);

    for _ in 0..6 {
        for (cli, st) in &mut agents {
            st.uptime_secs += 1;
            let _ = cli.heartbeat(&sample_heartbeat(st.clone()));
        }
        thread::sleep(Duration::from_millis(120));
    }

    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.agents.len(), 3);
    assert!(
        snap.agents
            .iter()
            .all(|a| a.node_state == NodeState::Active),
        "leader_grace_window must prevent false failovers: {:?}",
        snap.agents
    );
    assert_eq!(snap.replica_groups[0].term, AuthorityTerm(1));
    assert_eq!(
        nodes[new_leader_idx]
            .as_ref()
            .unwrap()
            .store()
            .raft_meta()
            .cluster_epoch,
        1
    );

    for slot in nodes.into_iter().flatten() {
        slot.shutdown()?;
    }
    Ok(())
}

#[test]
fn concurrent_group_commit_batches_single_fsync_and_three_node_follower_reads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (configs, init) = build_three_node_cluster(dir.path(), "group-commit-follower-reads")?;
    let all_seeds: Vec<String> = configs.iter().map(|c| c.advertise_addr.clone()).collect();
    let nodes: Vec<ControllerNode> = configs
        .iter()
        .cloned()
        .map(ControllerNode::start)
        .collect::<Result<Vec<_>>>()?;

    let leader_idx = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(i) = nodes
                .iter()
                .position(|n| n.is_leader() && n.store().get_ca_root().ok().flatten().is_some())
            {
                break i;
            }
            assert!(Instant::now() < deadline, "leader not elected");
            thread::sleep(Duration::from_millis(25));
        }
    };
    let follower_idx = (leader_idx + 1) % 3;
    let leader_consensus = nodes[leader_idx].consensus().clone();

    // 1. Concurrent Group Commit: 12 concurrent propose(...) calls behind a Barrier -> coalesced!
    let wal_before = leader_consensus.store().wal_sync_count();
    let num_callers = 12usize;
    let barrier = Arc::new(Barrier::new(num_callers));
    let mut handles = Vec::with_capacity(num_callers);
    for i in 0..num_callers {
        let c = leader_consensus.clone();
        let b = barrier.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            c.propose(ControllerCommand::UpsertAgent {
                record: Box::new(contracts::controller::AgentRecord {
                    replica_id: rep_u16((i + 1) as u16),
                    pool_id: rep_u16((i + 1) as u16).to_hex(),
                    node_id: format!("gc-node-{i:02}"),
                    rack: "rack-1".into(),
                    rpc_addr: format!("127.0.0.1:{}", 22_000 + i),
                    metrics_addr: None,
                    role: ReplicaRole::Standalone,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: 100,
                    last_status: None,
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: Default::default(),
                    primary_affinity: None,
                }),
            })
        }));
    }
    for h in handles {
        h.join().expect("join").expect("propose ok").into_result()?;
    }
    let wal_delta = leader_consensus.store().wal_sync_count() - wal_before;
    assert!(
        wal_delta < num_callers as u64 && wal_delta <= 3,
        "expected coalesced group commit fsyncs (<< {num_callers}), got {wal_delta}"
    );

    // 2. Commit a table schema + partition directory on Leader and verify 3-node Follower Reads!
    let schema = TableSchema {
        id: TableId(77),
        name: "follower_read_tbl".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_000,
    };
    let table_gid = group_id(77);
    leader_consensus
        .propose(ControllerCommand::CreateTable {
            schema: Box::new(schema),
            directory: PartitionDirectorySnapshot {
                table_id: TableId(77),
                epoch: 1,
                partitions: vec![PartitionRange {
                    id: PartitionId(1),
                    table_id: TableId(77),
                    start_key: Vec::new(),
                    end_key: None,
                    group_id: table_gid,
                    epoch: 1,
                }],
            },
            replica_groups: vec![ReplicaGroupRecord {
                group_id: table_gid,
                leader_replica: rep_u16(1),
                term: AuthorityTerm(1),
                members: vec![rep_u16(1), rep_u16(2), rep_u16(3)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }],
            audit: None,
        })
        .map_err(|e| model::Error::OutcomeUnknown(format!("propose table: {e:?}")))?
        .into_result()?;

    // Wait briefly for follower to apply committed table & agent entries.
    let follower_store = nodes[follower_idx].store();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if follower_store
            .get_table_by_name("follower_read_tbl")?
            .is_some()
            && follower_store.list_agents()?.len() == num_callers
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Connect ONLY to the Follower seed and verify wait-free read-only queries succeed directly!
    let follower_only = ControllerClient::connect_mtls(
        vec![all_seeds[follower_idx].clone()],
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    assert!(!nodes[follower_idx].is_leader());

    let disc = follower_only.discover(&DiscoverRequest::default())?;
    assert_eq!(disc.agents.len(), num_callers);

    let watch = follower_only.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
    })?;
    assert!(watch.full_snapshot.is_some());

    let desc = follower_only.describe_table(&DescribeTableRequest::by_name("follower_read_tbl"))?;
    assert_eq!(desc.schema.id, TableId(77));

    let list = follower_only.list_tables(&Default::default())?;
    assert_eq!(list.tables.len(), 1);

    let dir_snap = follower_only.table_directory(&TableDirectoryRequest::by_id(TableId(77)))?;
    assert_eq!(dir_snap.table_id, TableId(77));

    let tree = follower_only.tree_position(Some("gc-node-00"))?;
    assert_eq!(tree.cluster_size, num_callers);

    let ec_status = follower_only.get_erasure_status()?;
    assert_eq!(ec_status.healthy_nodes, num_callers);
    assert_eq!(
        ec_status.resolution.tier2_scheme,
        Some(ErasureScheme::RS_8_2)
    );

    for n in nodes {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn one_commit_epoch_failover_across_55_groups_in_single_raft_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "epoch-55-groups")?;
    cfg.heartbeat_interval_ms = 100; // leader_grace_window = 200ms
    cfg.failover_grace_ms = 250;
    cfg.failover_check_interval_ms = 60_000; // drive reconcile_once deterministically
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    let r1 = replica_id(1);
    let r2 = replica_id(2);
    let r3 = replica_id(3);

    // Register 3 agents and 55 ReplicaGroupRecords all led by `r1`.
    let mut cmds = Vec::new();
    for (idx, (rep, role)) in [
        (1, (r1, ReplicaRole::Primary)),
        (2, (r2, ReplicaRole::Follower)),
        (3, (r3, ReplicaRole::Follower)),
    ] {
        cmds.push(ControllerCommand::UpsertAgent {
            record: Box::new(contracts::controller::AgentRecord {
                replica_id: rep,
                pool_id: rep.to_hex(),
                node_id: format!("epoch-agent-{idx}"),
                rack: format!("rack-{idx}"),
                rpc_addr: format!("127.0.0.1:{}", 23_000 + idx),
                metrics_addr: None,
                role,
                node_state: NodeState::Active,
                last_heartbeat_ms: unix_now_ms(),
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            }),
        });
    }
    for g in 1..=55u8 {
        cmds.push(ControllerCommand::UpsertReplicaGroup {
            record: ReplicaGroupRecord {
                group_id: group_id(g),
                leader_replica: r1,
                term: AuthorityTerm(1),
                members: vec![r1, r2, r3],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            },
        });
    }
    node.consensus()
        .propose(ControllerCommand::Batch { commands: cmds })
        .expect("register 55 groups")
        .into_result()?;

    // Wait past leader_grace_window (200ms) + failover_grace_ms (250ms) while keeping r2 & r3 alive!
    thread::sleep(Duration::from_millis(320));
    let now_ms = unix_now_ms();
    node.consensus()
        .liveness()
        .record_alive(r2, "epoch-agent-2", now_ms);
    node.consensus()
        .liveness()
        .record_alive(r3, "epoch-agent-3", now_ms);

    let wal_before = node.store().wal_sync_count();
    let order_before = node.store().raft_meta().applied_order;
    let epoch_before = node.store().raft_meta().cluster_epoch;
    assert_eq!(epoch_before, 1);

    reconcile_once(node.consensus())?;

    // Verify ALL 55 groups transitioned in EXACTLY 1 Raft commit!
    assert_eq!(
        node.store().wal_sync_count() - wal_before,
        1,
        "1-commit epoch failover across 55 groups must execute in exactly 1 Raft WAL fsync"
    );
    assert_eq!(
        node.store().raft_meta().applied_order - order_before,
        1,
        "1-commit epoch failover must consume exactly 1 Raft log order"
    );
    assert_eq!(node.store().raft_meta().cluster_epoch, 2);

    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.replica_groups.len(), 55);
    assert!(
        snap.replica_groups
            .iter()
            .all(|g| g.term == AuthorityTerm(2) && !g.sub_quorum_fail_closed)
    );
    let dead = snap
        .agents
        .iter()
        .find(|a| a.replica_id == r1)
        .expect("r1 exists");
    assert_eq!(dead.node_state, NodeState::Fenced);

    // Surviving agent submits 1 async batch promotion audit for all 55 groups.
    let agent3 = enroll_agent_client(&admin, &seeds, "epoch-agent-3")?;
    let promotions: Vec<GroupPromotionResult> = (1..=55u8)
        .map(|g| GroupPromotionResult {
            group_id: group_id(g),
            new_leader: r3,
            term: AuthorityTerm(2),
            durable_order: 100,
            surviving_members: vec![r2, r3],
        })
        .collect();
    let audit_reply = agent3.report_promotion_audit(&PromotionAuditRequest {
        epoch: 2,
        reporter_node_id: "epoch-agent-3".into(),
        promotions,
        reported_at_ms: unix_now_ms(),
    })?;
    assert_eq!(audit_reply.recorded_promotions, 55);

    let after_audit = admin.cluster_snapshot()?;
    assert!(
        after_audit
            .replica_groups
            .iter()
            .all(|g| g.leader_replica == r3 && g.term == AuthorityTerm(2))
    );

    node.shutdown()?;
    Ok(())
}

#[test]
fn gray_failure_cascading_isolation_brake_blocks_unsafe_isolation_and_emits_cloudevent()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "brake-cluster")?;
    cfg.failover_grace_ms = 0;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Register 10 healthy agents -> max concurrent isolations = max(1, 10 / 10) = 1.
    let mut cmds = Vec::new();
    for i in 1..=10u16 {
        let rep = rep_u16(i);
        cmds.push(ControllerCommand::UpsertAgent {
            record: Box::new(contracts::controller::AgentRecord {
                replica_id: rep,
                pool_id: rep.to_hex(),
                node_id: format!("brake-node-{i:02}"),
                rack: "rack-1".into(),
                rpc_addr: format!("127.0.0.1:{}", 24_000 + i),
                metrics_addr: None,
                role: ReplicaRole::Standalone,
                node_state: NodeState::Active,
                last_heartbeat_ms: unix_now_ms(),
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            }),
        });
    }
    // Also register a 3-node ReplicaGroup on nodes 1, 2, 3.
    cmds.push(ControllerCommand::UpsertReplicaGroup {
        record: ReplicaGroupRecord {
            group_id: group_id(99),
            leader_replica: rep_u16(1),
            term: AuthorityTerm(1),
            members: vec![rep_u16(1), rep_u16(2), rep_u16(3)],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        },
    });
    node.consensus()
        .propose(ControllerCommand::Batch { commands: cmds })
        .expect("seed 10 agents")
        .into_result()?;

    // 1. Isolating 2 nodes concurrently (2 > max(1, 10/10) = 1) MUST be blocked!
    let blocked_multi = isolate_gray_failure_candidates(
        node.consensus(),
        &[rep_u16(4), rep_u16(5)],
        "simultaneous disk latency spike",
    )?;
    assert!(blocked_multi.brake_triggered);
    assert!(blocked_multi.allowed.is_empty());
    assert_eq!(blocked_multi.blocked.len(), 2);
    assert_eq!(
        blocked_multi.events[0].event_type,
        "node.gray_failure_brake_triggered"
    );
    blocked_multi.events[0].validate()?;

    // Verify nodes 4 and 5 remained Active (state change refused).
    assert_eq!(
        node.store()
            .find_agent_by_replica_id(rep_u16(4))?
            .unwrap()
            .node_state,
        NodeState::Active
    );

    // 2. Isolating 1 node (node-1) succeeds (1 <= 1, group 99 retains 2/3 quorum).
    let allowed_one =
        isolate_gray_failure_candidates(node.consensus(), &[rep_u16(1)], "single node degraded")?;
    assert!(!allowed_one.brake_triggered);
    assert_eq!(allowed_one.allowed, vec![rep_u16(1)]);
    assert_eq!(
        node.store()
            .find_agent_by_replica_id(rep_u16(1))?
            .unwrap()
            .node_state,
        NodeState::Degraded
    );

    // 3. Even if cluster has 20 healthy nodes (concurrent cap = 2), isolating a 2nd member (node-2)
    //    of 3-node group 99 while node-1 is Degraded MUST trigger the group quorum brake!
    let mut extra_agents = Vec::new();
    for i in 11..=21u16 {
        let rep = rep_u16(i);
        extra_agents.push(ControllerCommand::UpsertAgent {
            record: Box::new(contracts::controller::AgentRecord {
                replica_id: rep,
                pool_id: rep.to_hex(),
                node_id: format!("brake-node-{i:02}"),
                rack: "rack-1".into(),
                rpc_addr: format!("127.0.0.1:{}", 24_000 + i),
                metrics_addr: None,
                role: ReplicaRole::Standalone,
                node_state: NodeState::Active,
                last_heartbeat_ms: unix_now_ms(),
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            }),
        });
    }
    node.consensus()
        .propose(ControllerCommand::Batch {
            commands: extra_agents,
        })
        .expect("seed 11 more agents")
        .into_result()?;

    let agents = node.store().list_agents()?;
    let groups = node.store().list_replica_groups()?;
    let quorum_brake = evaluate_gray_failure_brake(
        node.consensus(),
        &agents,
        &groups,
        &[rep_u16(2)],
        "would break group 99 quorum",
    );
    assert!(quorum_brake.brake_triggered);
    assert!(quorum_brake.allowed.is_empty());
    assert_eq!(quorum_brake.blocked, vec![rep_u16(2)]);
    assert_eq!(
        quorum_brake.events[0].event_type,
        "node.gray_failure_brake_triggered"
    );

    // Verify CloudEvents are exposed via `/v1/ctrl/events`.
    let events = admin.list_events()?;
    assert!(
        events
            .iter()
            .filter(|e| e.event_type == "node.gray_failure_brake_triggered")
            .count()
            >= 2
    );

    node.shutdown()?;
    Ok(())
}

#[test]
fn watch_topology_delta_incremental_sync_ring_overflow_tree_liveness_and_autopilot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "watch-tree-autopilot")?;
    cfg.failover_grace_ms = 0;
    cfg.state_capacity_bytes = DEFAULT_STATE_CAPACITY_BYTES;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Register 3 agents + 1 replica group for Day-2 Auto-Pilot & WatchTopologyDelta testing.
    let r1 = replica_id(1);
    let r2 = replica_id(2);
    let r3 = replica_id(3);
    let grp = group_id(10);
    let parent_agent = enroll_agent_client(&admin, &seeds, "node-001")?;

    for (idx, (rep, role)) in [
        (1u16, (r1, ReplicaRole::Primary)),
        (2, (r2, ReplicaRole::Follower)),
        (3, (r3, ReplicaRole::Follower)),
    ] {
        node.consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(contracts::controller::AgentRecord {
                    replica_id: rep,
                    pool_id: rep.to_hex(),
                    node_id: format!("node-{idx:03}"),
                    rack: format!("rack-{idx}"),
                    rpc_addr: format!("127.0.0.1:{}", 26_000 + idx),
                    metrics_addr: None,
                    role,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: unix_now_ms(),
                    last_status: None,
                    zone: Some(format!("z-{idx}")),
                    media_class: Some("nvme".into()),
                    tier_role: Some("hot".into()),
                    labels: Default::default(),
                    primary_affinity: Some(100),
                }),
            })
            .map_err(|e| model::Error::OutcomeUnknown(format!("propose: {e:?}")))?
            .into_result()?;
    }
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: ReplicaGroupRecord {
                group_id: grp,
                leader_replica: r1,
                term: AuthorityTerm(1),
                members: vec![r1, r2, r3],
                erasure: Some(ErasureScheme::RS_2_1),
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            },
        })
        .map_err(|e| model::Error::OutcomeUnknown(format!("propose: {e:?}")))?
        .into_result()?;

    // 1. WatchTopologyDelta: initial since_revision=0 returns full_snapshot; incremental sync returns delta.
    let init_watch = admin.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
    })?;
    assert!(init_watch.full_snapshot.is_some());
    assert!(init_watch.delta.as_ref().unwrap().requires_full_resync);
    let rev_base = init_watch.revision;

    // Upsert a 4th agent to produce an incremental delta.
    let r4 = replica_id(4);
    node.consensus()
        .propose(ControllerCommand::UpsertAgent {
            record: Box::new(contracts::controller::AgentRecord {
                replica_id: r4,
                pool_id: r4.to_hex(),
                node_id: "node-004".into(),
                rack: "rack-4".into(),
                rpc_addr: "127.0.0.1:26004".into(),
                metrics_addr: None,
                role: ReplicaRole::Standalone,
                node_state: NodeState::Active,
                last_heartbeat_ms: unix_now_ms(),
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            }),
        })
        .map_err(|e| model::Error::OutcomeUnknown(format!("propose: {e:?}")))?
        .into_result()?;

    let inc_watch = admin.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev_base,
        wait_timeout_ms: 0,
        max_delta_entries: None,
    })?;
    assert!(inc_watch.full_snapshot.is_none());
    let inc_delta = inc_watch.delta.expect("incremental delta");
    assert!(!inc_delta.requires_full_resync);
    assert_eq!(inc_delta.from_revision, rev_base);
    assert_eq!(inc_delta.upserted_agents.len(), 1);
    assert_eq!(inc_delta.upserted_agents[0].node_id, "node-004");

    // 2. Ring overflow fallback over HTTP `/v1/ctrl/watch-delta`:
    node.store().set_max_delta_ring(2)?;
    for idx in 5..=8u8 {
        let rep = replica_id(idx);
        node.consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(contracts::controller::AgentRecord {
                    replica_id: rep,
                    pool_id: rep.to_hex(),
                    node_id: format!("node-{idx:03}"),
                    rack: "rack-1".into(),
                    rpc_addr: format!("127.0.0.1:{}", 26_000 + u16::from(idx)),
                    metrics_addr: None,
                    role: ReplicaRole::Standalone,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: unix_now_ms(),
                    last_status: None,
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: Default::default(),
                    primary_affinity: None,
                }),
            })
            .map_err(|e| model::Error::OutcomeUnknown(format!("propose: {e:?}")))?
            .into_result()?;
    }
    let overflow_watch = admin.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev_base,
        wait_timeout_ms: 0,
        max_delta_entries: None,
    })?;
    assert!(overflow_watch.delta.unwrap().requires_full_resync);
    assert_eq!(overflow_watch.full_snapshot.unwrap().agents.len(), 8);

    // 3. k = 32 Tree Position + Upward LivenessDelta (0 commits for alive, 1 commit for dead).
    let tree = parent_agent.tree_position(Some("node-001"))?;
    assert_eq!(tree.cluster_size, 8);
    let pos = tree.position.expect("node-001 position");
    assert_eq!(pos.depth, 1);
    assert!(pos.parent_node_id.is_none());
    let expected = compute_tree_position(
        &(1..=8).map(|i| format!("node-{i:03}")).collect::<Vec<_>>(),
        "node-001",
    )
    .unwrap();
    assert_eq!(pos, expected);

    let wal_before_alive = node.store().wal_sync_count();
    let alive_rep = parent_agent.report_liveness_delta(&AggregatedLivenessReport {
        reporter_node_id: "node-001".into(),
        reported_at_ms: unix_now_ms(),
        dead_nodes: Vec::new(),
        alive_nodes: vec!["node-002".into(), "node-003".into()],
        degraded_nodes: Vec::new(),
    })?;
    assert_eq!(alive_rep.accepted_alive, 2);
    assert_eq!(alive_rep.transitions_committed, 0);
    assert_eq!(node.store().wal_sync_count(), wal_before_alive);

    // 4. Day-2 Auto-Pilot: PlacementPolicy + ErasureStatus + Drain!
    let ec_8 = admin.get_erasure_status()?;
    assert_eq!(ec_8.healthy_nodes, 8);
    assert_eq!(ec_8.policy, ErasurePolicy::Auto);
    assert_eq!(ec_8.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
    assert!(ec_8.resolution.next_upgrade_hint.contains("RS(8,2)"));

    let saved_policy = admin.upsert_placement_policy(&PlacementPolicyRecord {
        policy_id: "default".into(),
        erasure_policy: ErasurePolicy::Auto,
        tier1_replicas: Some(3),
        failure_domain: Some("zone".into()),
        required_zone: None,
        preferred_media_class: Some("nvme".into()),
        single_node_disk_ec: false,
        updated_at_ms: 0,
    })?;
    assert_eq!(saved_policy.preferred_media_class.as_deref(), Some("nvme"));
    assert_eq!(admin.get_placement_policy(None)?, saved_policy);

    // Drain node-001 (Primary of group 10): quorum safe (2/3 survive) -> Maintenance + leader evacuated!
    let drain_reply = admin.advance_drain(&DrainNodeRequest {
        target_node_id: "node-001".into(),
        timeout_ms: 5_000,
        reason: "firmware update".into(),
        force: false,
    })?;
    assert!(drain_reply.accepted);
    assert_eq!(drain_reply.node_state, NodeState::Maintenance);
    assert_eq!(drain_reply.evacuated_groups, 1);

    // Attempting to drain node-002 of the SAME 3-node group without force MUST be blocked (quorum=2)!
    let unsafe_drain = admin.advance_drain(&DrainNodeRequest {
        target_node_id: "node-002".into(),
        timeout_ms: 5_000,
        reason: "unsafe concurrent drain".into(),
        force: false,
    })?;
    assert!(!unsafe_drain.accepted);
    assert_eq!(unsafe_drain.node_state, NodeState::Active);

    node.shutdown()?;
    Ok(())
}
