use super::common::{
    build_single_node_cluster, build_three_node_cluster, de, enroll_peer, group_id, mk_admin,
    mk_agent_record, mk_group, rep_u16, replica_id, sample_agent_status, sample_heartbeat,
    start_three_nodes, wait_for_leader, watch_req,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::{AggregatedLivenessReport, DiscoverRequest, PeerRole, compute_tree_position},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaRole},
};
use gamja_controller::{
    ControllerNode,
    config::DEFAULT_STATE_CAPACITY_BYTES,
    failover::reconcile_once,
    store::ControllerCommand as Cmd,
    svc::autopilot::{evaluate_gray_failure_brake, isolate_gray_failure_candidates},
};
use model::{Error, Result};
use pki::now_ms;
use std::{
    net::{Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    thread,
    time::Duration,
};
use transport::{control::GroupPromotionResult, control::PromotionAuditRequest};

fn propose_ok(node: &ControllerNode, cmd: Cmd) -> Result<()> {
    node.consensus()
        .propose(cmd)
        .map_err(|e| Error::OutcomeUnknown(format!("propose: {e:?}").into()))?
        .into_result()?;
    Ok(())
}
fn seed_agents(
    node: &ControllerNode,
    ids: RangeInclusive<u16>,
    rack: &str,
    base_port: u16,
    meta: bool,
) -> Result<()> {
    let cmds: Vec<_> = ids
        .map(|i| {
            let nm = format!("node-{i:04}");
            let st = meta.then(|| {
                let mut s = sample_agent_status(
                    rep_u16(i),
                    &nm,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, base_port + i)),
                    ReplicaRole::Standalone,
                    NodeState::Active,
                );
                s.group_id = None;
                s
            });
            let mut r = mk_agent_record(
                rep_u16(i),
                nm,
                rack,
                base_port + i,
                ReplicaRole::Standalone,
                st,
            );
            if meta {
                (
                    r.last_heartbeat_ms,
                    r.zone,
                    r.media_class,
                    r.tier_role,
                    r.primary_affinity,
                ) = (
                    1_000,
                    Some("zone-a".into()),
                    Some("nvme".into()),
                    Some("hot".into()),
                    Some(100),
                );
            }
            Cmd::UpsertAgent {
                record: Box::new(r),
            }
        })
        .collect();
    for ch in cmds.chunks(32) {
        propose_ok(
            node,
            Cmd::Batch {
                commands: ch.to_vec(),
            },
        )?;
    }
    Ok(())
}

#[test]
fn leader_failover_respects_leader_grace_window_zero_false_failovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut configs, init) = build_three_node_cluster(dir.path(), "grace-window-cluster")?;
    for c in &mut configs {
        (
            c.heartbeat_interval_ms,
            c.failover_grace_ms,
            c.failover_check_interval_ms,
        ) = (300, 500, 100);
    }
    let (mut nodes, ldr, seeds, _) = start_three_nodes(&configs)?;
    let admin = mk_admin(seeds.clone(), &init)?;

    let mut agents = Vec::new();
    for i in 1..=3u8 {
        let nm = format!("grace-agent-{i}");
        let (_, _, cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, &nm)?;
        let st = sample_agent_status(
            replica_id(i),
            &nm,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 21_000 + u16::from(i))),
            if i == 1 {
                ReplicaRole::Primary
            } else {
                ReplicaRole::Follower
            },
            NodeState::Active,
        );
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
        agents.push((cli, st));
    }
    let pulse = |ag: &mut Vec<(transport::ControllerClient, contracts::agent::AgentStatus)>,
                 n: usize,
                 ms: u64| {
        for _ in 0..n {
            for (c, s) in ag.iter_mut() {
                s.uptime_secs += 1;
                let _ = c.heartbeat(&sample_heartbeat(s.clone()));
            }
            thread::sleep(Duration::from_millis(ms));
        }
    };
    pulse(&mut agents, 7, 110);
    drop(nodes[ldr].take().unwrap());
    let nl = wait_for_leader(&nodes, Duration::from_secs(4)).expect("new leader");
    pulse(&mut agents, 6, 120);
    let snap = admin.cluster_snapshot()?;
    assert!(
        nl != ldr
            && snap.agents.len() == 3
            && snap
                .agents
                .iter()
                .all(|a| a.node_state == NodeState::Active)
            && snap.replica_groups[0].term == AuthorityTerm(1)
            && nodes[nl]
                .as_ref()
                .unwrap()
                .store()
                .raft_meta()
                .cluster_epoch
                == 1
    );
    for n in nodes.into_iter().flatten() {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn one_commit_epoch_failover_across_55_groups_in_single_raft_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "epoch-55-groups")?;
    (
        cfg.heartbeat_interval_ms,
        cfg.failover_grace_ms,
        cfg.failover_check_interval_ms,
    ) = (100, 250, 60_000);
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, r1, r2, r3) = (
        mk_admin(seeds.clone(), &init)?,
        replica_id(1),
        replica_id(2),
        replica_id(3),
    );

    let mut cmds: Vec<_> = [
        (1u16, r1, ReplicaRole::Primary),
        (2, r2, ReplicaRole::Follower),
        (3, r3, ReplicaRole::Follower),
    ]
    .into_iter()
    .map(|(i, r, role)| Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            r,
            format!("epoch-agent-{i}"),
            format!("rack-{i}"),
            23_000 + i,
            role,
            None,
        )),
    })
    .collect();
    cmds.extend((1..=55u8).map(|g| Cmd::UpsertReplicaGroup {
        record: Box::new(mk_group(group_id(g), r1, vec![r1, r2, r3])),
    }));
    propose_ok(&node, Cmd::Batch { commands: cmds })?;

    thread::sleep(Duration::from_millis(320));
    let now = now_ms();
    node.ephemeral().record_alive(r2, "epoch-agent-2", now);
    node.ephemeral().record_alive(r3, "epoch-agent-3", now);
    let (wal0, ord0) = (
        node.store().wal_sync_count(),
        node.store().raft_meta().applied_order,
    );
    reconcile_once(node.consensus())?;
    let snap = admin.cluster_snapshot()?;
    assert!(
        node.store().wal_sync_count() - wal0 == 1
            && node.store().raft_meta().applied_order - ord0 == 1
            && node.store().raft_meta().cluster_epoch == 2
            && snap.replica_groups.len() == 55
            && snap
                .replica_groups
                .iter()
                .all(|g| g.term == AuthorityTerm(2) && !g.sub_quorum_fail_closed)
            && snap
                .agents
                .iter()
                .find(|a| a.replica_id == r1)
                .unwrap()
                .node_state
                == NodeState::Fenced
    );

    let (_, _, a3) = enroll_peer(&admin, &seeds, PeerRole::Agent, "epoch-agent-3")?;
    let proms = (1..=55u8)
        .map(|g| GroupPromotionResult {
            group_id: group_id(g),
            new_leader: r3,
            term: AuthorityTerm(2),
            durable_order: 100,
            surviving_members: vec![r2, r3],
        })
        .collect();
    let rep = a3.report_promotion_audit(&PromotionAuditRequest {
        epoch: 2,
        promotions: proms,
        reported_at_ms: now_ms(),
    })?;
    assert!(
        rep.recorded_promotions == 55
            && admin
                .cluster_snapshot()?
                .replica_groups
                .iter()
                .all(|g| g.leader_replica == r3 && g.term == AuthorityTerm(2))
    );
    node.shutdown()
}

#[test]
fn watch_delta_tree_liveness_gray_failure_brake_and_220_agent_heartbeat_storm() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "scale-single-node")?;
    (cfg.failover_grace_ms, cfg.state_capacity_bytes) = (0, DEFAULT_STATE_CAPACITY_BYTES);
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, r1, r2, r3) = (
        mk_admin(seeds.clone(), &init)?,
        rep_u16(1),
        rep_u16(2),
        rep_u16(3),
    );
    let (_, _, parent) = enroll_peer(&admin, &seeds, PeerRole::Agent, "node-0001")?;

    // 1. WatchTopologyDelta incremental + ring overflow + tree liveness + auto-EC + policy + drain.
    for (i, r, role) in [
        (1u16, r1, ReplicaRole::Primary),
        (2, r2, ReplicaRole::Follower),
        (3, r3, ReplicaRole::Follower),
    ] {
        propose_ok(
            &node,
            Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    r,
                    format!("node-{i:04}"),
                    format!("rack-{i}"),
                    26_000 + i,
                    role,
                    None,
                )),
            },
        )?;
    }
    let mut g10 = mk_group(group_id(10), r1, vec![r1, r2, r3]);
    g10.erasure = Some(ErasureScheme::RS_2_1);
    propose_ok(
        &node,
        Cmd::UpsertReplicaGroup {
            record: Box::new(g10),
        },
    )?;

    let w0 = admin.watch_topology_delta(&watch_req(0))?;
    let rev = w0.revision;
    propose_ok(
        &node,
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                rep_u16(4),
                "node-0004",
                "rack-4",
                26_004,
                ReplicaRole::Standalone,
                None,
            )),
        },
    )?;
    let wi = admin.watch_topology_delta(&watch_req(rev))?;
    assert!(
        w0.full_snapshot.is_some()
            && w0.delta.unwrap().requires_full_resync
            && wi.full_snapshot.is_none()
            && !wi.delta.as_ref().unwrap().requires_full_resync
            && wi.delta.unwrap().upserted_agents[0].node_id == "node-0004"
    );

    node.store().set_max_delta_ring(2)?;
    for i in 5..=8u16 {
        propose_ok(
            &node,
            Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    rep_u16(i),
                    format!("node-{i:04}"),
                    "rack-1",
                    26_000 + i,
                    ReplicaRole::Standalone,
                    None,
                )),
            },
        )?;
    }
    let wo = admin.watch_topology_delta(&watch_req(rev))?;
    let (tree, exp) = (
        parent.tree_position(Some("node-0001"))?,
        compute_tree_position(
            &(1..=8).map(|i| format!("node-{i:04}")).collect::<Vec<_>>(),
            "node-0001",
        )
        .unwrap(),
    );
    let w_al = node.store().wal_sync_count();
    // At N=8 <= TREE_FANOUT, node-0001 has no tree children; reporting non-subtree peers fails closed.
    assert!(matches!(
        parent.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: vec!["node-0002".into(), "node-0003".into()],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    let lr = parent.report_liveness_delta(&AggregatedLivenessReport {
        reported_at_ms: now_ms(),
        dead_nodes: vec![],
        alive_nodes: vec![],
        degraded_nodes: vec![],
    })?;
    let w_after_lv = node.store().wal_sync_count();
    let ec8 = admin.get_erasure_status()?;
    let pol = admin.upsert_placement_policy(&de(r#"{"policy_id":"default","erasure_policy":"auto","tier1_replicas":3,"failure_domain":"zone","required_zone":null,"preferred_media_class":"nvme","single_node_disk_ec":false,"updated_at_ms":0}"#))?;
    let d1 = admin.advance_drain(&de(
        r#"{"target_node_id":"node-0001","timeout_ms":5000,"reason":"fw","force":false}"#,
    ))?;
    let d2 = admin.advance_drain(&de(
        r#"{"target_node_id":"node-0002","timeout_ms":5000,"reason":"unsafe","force":false}"#,
    ))?;
    assert!(
        wo.delta.unwrap().requires_full_resync
            && wo.full_snapshot.unwrap().agents.len() == 8
            && tree.cluster_size == 8
            && tree.position.unwrap() == exp
            && lr.accepted_alive == 0
            && lr.transitions_committed == 0
            && w_after_lv == w_al
            && ec8.healthy_nodes == 8
            && ec8.policy == ErasurePolicy::Auto
            && ec8.resolution.tier2_scheme == Some(ErasureScheme::RS_4_2)
            && ec8.resolution.next_upgrade_hint.contains("RS(8,2)")
            && admin.get_placement_policy(None)? == pol
            && d1.accepted
            && d1.node_state == NodeState::Maintenance
            && d1.evacuated_groups == 1
            && !d2.accepted
            && d2.node_state == NodeState::Active
    );

    // 2. Gray-failure cascading isolation brake (ratio > 10% blocks, single allowed, quorum-breaking blocks).
    propose_ok(
        &node,
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r1,
                "node-0001",
                "rack-1",
                26_001,
                ReplicaRole::Primary,
                None,
            )),
        },
    )?;
    seed_agents(&node, 9..=10, "rack-1", 26_000, false)?;
    let blk =
        isolate_gray_failure_candidates(node.consensus(), &[rep_u16(4), rep_u16(5)], "spike")?;
    blk.events[0].validate()?;
    let ok1 = isolate_gray_failure_candidates(node.consensus(), &[r1], "single")?;
    seed_agents(&node, 11..=21, "rack-1", 26_000, false)?;
    let qb = evaluate_gray_failure_brake(
        node.consensus(),
        &node.store().list_agents_arc(),
        &node.store().list_replica_groups_arc()?,
        &[r2],
        "quorum",
    );
    assert!(
        blk.brake_triggered
            && blk.allowed.is_empty()
            && blk.blocked.len() == 2
            && blk.events[0].event_type == "node.gray_failure_brake_triggered"
            && node
                .store()
                .find_agent_by_replica_id(rep_u16(4))?
                .unwrap()
                .node_state
                == NodeState::Active
            && !ok1.brake_triggered
            && ok1.allowed == [r1]
            && node
                .store()
                .find_agent_by_replica_id(r1)?
                .unwrap()
                .node_state
                == NodeState::Degraded
            && qb.brake_triggered
            && qb.blocked == [r2]
            && admin
                .list_events()?
                .iter()
                .filter(|e| e.event_type == "node.gray_failure_brake_triggered")
                .count()
                >= 2
    );

    // 3. Heartbeat storm across 220+ agents -> 0 Raft WAL fsyncs & 0 revision bumps.
    let total = 220u16;
    propose_ok(
        &node,
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r1,
                "node-0001",
                "rack-1",
                26_001,
                ReplicaRole::Primary,
                None,
            )),
        },
    )?;
    seed_agents(&node, 22..=total, "rack-a", 26_000, true)?;
    let (_, _, acli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "storm-live-agent")?;
    let mut lst = sample_agent_status(
        rep_u16(999),
        "storm-live-agent",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 25_000)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    lst.group_id = None;
    let mut lhb = sample_heartbeat(lst);
    (
        lhb.zone,
        lhb.media_class,
        lhb.tier_role,
        lhb.primary_affinity,
    ) = (
        Some("zone-a".into()),
        Some("nvme".into()),
        Some("hot".into()),
        Some(100),
    );
    acli.heartbeat(&lhb)?;

    let (wal0, app0, rev0) = (
        node.store().wal_sync_count(),
        node.store().raft_meta().applied_order,
        node.store().raft_meta().revision,
    );
    let parent_subtree = parent
        .tree_position(Some("node-0001"))?
        .position
        .unwrap()
        .children_node_ids;
    assert!(!parent_subtree.is_empty());
    // Leaf agent cannot report nodes outside its subtree.
    assert!(matches!(
        acli.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: vec!["node-0002".into()],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    for r in 1..=3u64 {
        (lhb.status.uptime_secs, lhb.status.disk.committed_bytes) = (200 + r * 10, r * 8192);
        (lhb.status.in_flight_maintenance, lhb.in_flight_maintenance) = (
            vec![MaintenanceKind::AutoSealer],
            vec![MaintenanceKind::AutoSealer],
        );
        let lr = parent.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: parent_subtree.clone(),
            degraded_nodes: vec![],
        })?;
        assert!(
            acli.heartbeat(&lhb)?.revision == rev0
                && lr.accepted_alive == parent_subtree.len()
                && lr.transitions_committed == 0
                && lr.revision == rev0
        );
    }
    let disc = admin.discover(&DiscoverRequest::default())?;
    let le = disc
        .agents
        .iter()
        .find(|a| a.node_id == "storm-live-agent")
        .unwrap();
    assert!(
        node.store().wal_sync_count() == wal0
            && node.store().raft_meta().applied_order == app0
            && node.store().raft_meta().revision == rev0
            && disc.agents.len() == total as usize + 1
            && le.last_status.as_ref().unwrap().in_flight_maintenance
                == [MaintenanceKind::AutoSealer]
            && disc
                .agents
                .iter()
                .find(|a| a.node_id == "node-0193")
                .unwrap()
                .last_heartbeat_ms
                > 1_000
    );
    node.shutdown()
}
