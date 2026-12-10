use super::common::{
    build_single_node_cluster, build_three_node_cluster, de, enroll_peer, group_id, mk_admin,
    mk_agent_record, mk_group, rep_u16, replica_id, sample_agent_status, sample_heartbeat,
    start_three_nodes, topology, wait_for_leader, watch_req,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::{AggregatedLivenessReport, PeerRole, compute_tree_position},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaRole},
};
use gamja_controller::{
    ControllerNode,
    config::DEFAULT_STATE_CAPACITY_BYTES,
    failover::{ReconcileOutcome, reconcile_once, reconcile_once_at},
    store::ControllerCommand as Cmd,
    svc::autopilot::isolate_gray_failure_candidates,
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

fn deliver_heartbeats(
    phase: &str,
    agents: &mut [(transport::ControllerClient, contracts::agent::AgentStatus)],
) -> String {
    let mut outcomes = Vec::with_capacity(agents.len());
    let mut first_err: Option<(String, String)> = None;
    for (cli, status) in agents.iter_mut() {
        status.uptime_secs += 1;
        match cli.heartbeat(&sample_heartbeat(status.clone())) {
            Ok(reply) => outcomes.push(format!(
                "{}=ok(rev={},server_ms={})",
                status.node_id, reply.revision, reply.server_time_ms
            )),
            Err(err) => {
                let msg = format!("{err:?}");
                outcomes.push(format!("{}=err({msg})", status.node_id));
                if first_err.is_none() {
                    first_err = Some((status.node_id.clone(), msg));
                }
            }
        }
    }
    let summary = outcomes.join(", ");
    if let Some((agent, err)) = first_err {
        panic!("phase={phase}: heartbeat delivery failed for {agent}: {err}; outcomes=[{summary}]");
    }
    summary
}

fn assert_grace_phase(
    phase: &str,
    leader: &ControllerNode,
    admin: &transport::ControllerClient,
    expected_agents: &[(contracts::replication::ReplicaId, &str, NodeState)],
    expected_term: AuthorityTerm,
    expected_epoch: u64,
    hb_summary: &str,
) -> Result<()> {
    let snap = admin.cluster_snapshot()?;
    assert_eq!(
        snap.agents.len(),
        expected_agents.len(),
        "phase={phase}: unexpected agent count; heartbeats=[{hb_summary}]"
    );
    for &(rid, name, expected_state) in expected_agents {
        let actual = snap
            .agents
            .iter()
            .find(|a| a.replica_id == rid)
            .unwrap_or_else(|| {
                panic!("phase={phase}: missing agent {name} ({rid}); heartbeats=[{hb_summary}]")
            });
        assert_eq!(
            actual.node_state, expected_state,
            "phase={phase}: agent {name} ({rid}) state mismatch; heartbeats=[{hb_summary}]"
        );
    }
    assert_eq!(
        snap.replica_groups.len(),
        1,
        "phase={phase}: expected 1 replica group; heartbeats=[{hb_summary}]"
    );
    assert_eq!(
        snap.replica_groups[0].term, expected_term,
        "phase={phase}: group term mismatch; heartbeats=[{hb_summary}]"
    );
    let actual_epoch = leader.store().raft_meta().cluster_epoch;
    assert_eq!(
        actual_epoch, expected_epoch,
        "phase={phase}: cluster_epoch mismatch; heartbeats=[{hb_summary}]"
    );
    Ok(())
}

#[test]
fn leader_failover_respects_leader_grace_window_zero_false_failovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut configs, listeners, init) =
        build_three_node_cluster(dir.path(), "grace-window-cluster")?;
    for c in &mut configs {
        (
            c.heartbeat_interval_ms,
            c.failover_grace_ms,
            c.failover_check_interval_ms,
        ) = (300, 5_000, 0);
    }
    let (mut nodes, ldr, seeds, _) = start_three_nodes(&configs, listeners)?;
    assert!(
        nodes
            .iter()
            .flatten()
            .all(|n| !n.has_background_failover_reconciler()),
        "manual-reconcile grace test must disable background FailoverReconciler on all nodes"
    );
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
        agents.push((cli, st));
    }
    let expected_active = [
        (replica_id(1), "grace-agent-1", NodeState::Active),
        (replica_id(2), "grace-agent-2", NodeState::Active),
        (replica_id(3), "grace-agent-3", NodeState::Active),
    ];

    // Phase 1: Before handoff — deliver acknowledged heartbeats and verify a post-grace scan.
    let pre_hb = deliver_heartbeats("before-handoff", &mut agents);
    let old_leader = nodes[ldr].as_ref().unwrap();
    assert_eq!(
        old_leader.ephemeral().lease_count(),
        3,
        "phase=before-handoff: expected 3 volatile leases on initial leader; heartbeats=[{pre_hb}]"
    );
    let pre_elected = old_leader.ephemeral().leader_elected_at_ms();
    let grace_win = old_leader.ephemeral().leader_grace_window_ms();
    let pre_max_hb = agents
        .iter()
        .map(|(_, s)| {
            old_leader
                .ephemeral()
                .effective_heartbeat_ms(s.replica_id, 0)
        })
        .max()
        .unwrap();
    let pre_outcome = reconcile_once_at(
        old_leader.consensus(),
        pre_max_hb.max(pre_elected + grace_win),
    )?;
    assert_eq!(
        pre_outcome,
        ReconcileOutcome::ScannedHealthy { agents_scanned: 3 },
        "phase=before-handoff: expected healthy post-grace reconcile; heartbeats=[{pre_hb}]"
    );
    assert_grace_phase(
        "before-handoff",
        old_leader,
        &admin,
        &expected_active,
        AuthorityTerm(1),
        1,
        &pre_hb,
    )?;

    // Leader handoff: drop current leader and wait for a replacement leader.
    drop(nodes[ldr].take().unwrap());
    let nl = wait_for_leader(&nodes, Duration::from_secs(5))
        .expect("phase=handoff: replacement leader must be elected");
    assert_ne!(
        nl, ldr,
        "phase=handoff: new leader index must differ from stopped leader"
    );
    let new_leader = nodes[nl].as_ref().unwrap();
    let post_elected = new_leader.ephemeral().leader_elected_at_ms();
    let post_grace_win = new_leader.ephemeral().leader_grace_window_ms();
    assert!(
        post_elected > 0 && post_grace_win == 600,
        "phase=during-grace: unexpected leader grace metadata elected_ms={post_elected} grace_win={post_grace_win}"
    );

    // Phase 2: During grace — before re-heartbeats arrive, reconciliation MUST be suppressed.
    assert_eq!(
        new_leader.ephemeral().lease_count(),
        0,
        "phase=during-grace: new leader volatile leases must start empty before re-heartbeats"
    );
    let grace_outcome =
        reconcile_once_at(new_leader.consensus(), post_elected + post_grace_win / 2)?;
    assert_eq!(
        grace_outcome,
        ReconcileOutcome::SkippedInLeaderGraceWindow,
        "phase=during-grace: reconcile_once_at must skip while inside leader grace window"
    );
    assert_grace_phase(
        "during-grace",
        new_leader,
        &admin,
        &expected_active,
        AuthorityTerm(1),
        1,
        "none (pre-reheartbeat grace window)",
    )?;

    // Phase 3: Post-grace — deliver acknowledged heartbeats and verify an observed post-grace scan.
    let post_hb = deliver_heartbeats("post-grace", &mut agents);
    assert_eq!(
        new_leader.ephemeral().lease_count(),
        3,
        "phase=post-grace: expected all 3 agents to rebuild volatile leases on new leader; heartbeats=[{post_hb}]"
    );
    let post_max_hb = agents
        .iter()
        .map(|(_, s)| {
            new_leader
                .ephemeral()
                .effective_heartbeat_ms(s.replica_id, 0)
        })
        .max()
        .unwrap();
    let t_post_grace = post_max_hb.max(post_elected + post_grace_win);
    let post_outcome = reconcile_once_at(new_leader.consensus(), t_post_grace)?;
    assert_eq!(
        post_outcome,
        ReconcileOutcome::ScannedHealthy { agents_scanned: 3 },
        "phase=post-grace: expected healthy post-grace reconcile at t={t_post_grace} (elected={post_elected}, grace={post_grace_win}); heartbeats=[{post_hb}]"
    );
    assert_grace_phase(
        "post-grace",
        new_leader,
        &admin,
        &expected_active,
        AuthorityTerm(1),
        1,
        &post_hb,
    )?;

    for n in nodes.into_iter().flatten() {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn leader_grace_window_suppresses_expired_lease_during_grace_and_fences_after_grace() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "grace-window-controlled")?;
    (
        cfg.heartbeat_interval_ms,
        cfg.failover_grace_ms,
        cfg.failover_check_interval_ms,
    ) = (300, 200, 0);
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(
        !node.has_background_failover_reconciler(),
        "manual-reconcile grace test must disable background FailoverReconciler"
    );
    let admin = mk_admin(seeds, &init)?;

    let (r1, r2, r3) = (replica_id(1), replica_id(2), replica_id(3));
    let mut cmds = vec![
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r1,
                "ctrl-grace-agent-1",
                "rack-1",
                22_001,
                ReplicaRole::Primary,
                None,
            )),
        },
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r2,
                "ctrl-grace-agent-2",
                "rack-2",
                22_002,
                ReplicaRole::Follower,
                None,
            )),
        },
        Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r3,
                "ctrl-grace-agent-3",
                "rack-3",
                22_003,
                ReplicaRole::Follower,
                None,
            )),
        },
    ];
    cmds.push(Cmd::UpsertReplicaGroup {
        record: Box::new(mk_group(group_id(1), r1, vec![r1, r2, r3])),
    });
    propose_ok(&node, Cmd::Batch { commands: cmds })?;

    let elected = node.ephemeral().leader_elected_at_ms();
    let grace_win = node.ephemeral().leader_grace_window_ms();
    assert_eq!(
        grace_win, 600,
        "phase=setup: leader_grace_window_ms = 2 * heartbeat_interval_ms"
    );

    // Keep r2 and r3 fresh across the boundary; r1 gets no heartbeat so its effective timestamp
    // stays clamped at `elected` (expired once elapsed > failover_grace_ms = 200ms).
    let t_during_mid = elected + 300;
    let t_during_edge = elected + grace_win - 1;
    let t_after_grace = elected + grace_win;
    node.ephemeral()
        .record_alive(r2, "ctrl-grace-agent-2", t_after_grace);
    node.ephemeral()
        .record_alive(r3, "ctrl-grace-agent-3", t_after_grace);

    let all_active = [
        (r1, "ctrl-grace-agent-1", NodeState::Active),
        (r2, "ctrl-grace-agent-2", NodeState::Active),
        (r3, "ctrl-grace-agent-3", NodeState::Active),
    ];

    // During grace: r1's lease age (300ms and 599ms) exceeds failover_grace_ms (200ms),
    // yet leader_grace_window (600ms) MUST suppress failover.
    for (phase, eval_ms) in [
        ("during-grace-mid", t_during_mid),
        ("during-grace-edge", t_during_edge),
    ] {
        let outcome = reconcile_once_at(node.consensus(), eval_ms)?;
        assert_eq!(
            outcome,
            ReconcileOutcome::SkippedInLeaderGraceWindow,
            "phase={phase}: expired lease must be suppressed inside leader grace window (eval_ms={eval_ms}, elected={elected}, grace={grace_win})"
        );
        assert_grace_phase(
            phase,
            &node,
            &admin,
            &all_active,
            AuthorityTerm(1),
            1,
            "r1=expired(no-hb), r2=fresh, r3=fresh",
        )?;
    }

    // Exact post-grace boundary (elapsed == 600ms): r1 MUST qualify and be fenced,
    // advancing epoch 1 -> 2 and group term 1 -> 2 while r2 and r3 stay Active.
    let after_outcome = reconcile_once_at(node.consensus(), t_after_grace)?;
    assert_eq!(
        after_outcome,
        ReconcileOutcome::AdvancedEpoch {
            failed_agents: vec![r1],
        },
        "phase=after-grace: expired lease must qualify immediately once leader grace window ends"
    );
    let r1_fenced = [
        (r1, "ctrl-grace-agent-1", NodeState::Fenced),
        (r2, "ctrl-grace-agent-2", NodeState::Active),
        (r3, "ctrl-grace-agent-3", NodeState::Active),
    ];
    assert_grace_phase(
        "after-grace",
        &node,
        &admin,
        &r1_fenced,
        AuthorityTerm(2),
        2,
        "r1=expired(no-hb), r2=fresh, r3=fresh",
    )?;
    assert!(
        !admin.cluster_snapshot()?.replica_groups[0].sub_quorum_fail_closed,
        "phase=after-grace: surviving 2/3 followers retain quorum and must not fail closed"
    );

    node.shutdown()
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
    let qb = isolate_gray_failure_candidates(node.consensus(), &[r2], "quorum")?;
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
    let disc = topology(&admin)?;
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
