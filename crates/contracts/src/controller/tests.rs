use super::*;
use crate::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};

#[test]
fn audit_hash_chain_detects_tampering_and_gaps() -> Result<()> {
    let mut e1 = AuditEntry {
        seq: 1,
        timestamp_ms: 1_700_000_000_000,
        actor: "admin".into(),
        actor_role: PeerRole::CliAdmin,
        action: "join_token_issue".into(),
        target: "agent-1".into(),
        confirmation_digest: Some("abc123".into()),
        outcome: "ok".into(),
        detail: "issued".into(),
        prev_hash: [0; 32],
        entry_hash: [0; 32],
    };
    e1.entry_hash = e1.compute_hash();

    let mut e2 = AuditEntry {
        seq: 2,
        timestamp_ms: 1_700_000_001_000,
        actor: "console-1".into(),
        actor_role: PeerRole::Console,
        action: "gc_trigger".into(),
        target: "agent-1".into(),
        confirmation_digest: Some("def456".into()),
        outcome: "ok".into(),
        detail: "reclaimed 64MiB".into(),
        prev_hash: e1.entry_hash,
        entry_hash: [0; 32],
    };
    e2.entry_hash = e2.compute_hash();

    verify_audit_chain(&[e1.clone(), e2.clone()], Some([0; 32]))?;

    // Tamper detail byte -> Corruption.
    let mut tampered = e2.clone();
    tampered.detail = "reclaimed 0MiB".into();
    assert!(matches!(
        verify_audit_chain(&[e1.clone(), tampered], Some([0; 32])),
        Err(Error::Corruption(_))
    ));

    // Sequence gap -> Corruption.
    let mut gap = e2.clone();
    gap.seq = 3;
    gap.entry_hash = gap.compute_hash();
    assert!(matches!(
        verify_audit_chain(&[e1.clone(), gap], Some([0; 32])),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn controller_dto_validation_enforces_bounds() -> Result<()> {
    JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    }
    .validate()?;

    assert!(
        JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: None,
            ttl_secs: 0,
            max_uses: 1,
        }
        .validate()
        .is_err()
    );

    assert!(
        DiscoverRequest {
            since_revision: 0,
            wait_timeout_ms: MAX_DISCOVER_WAIT_MS + 1,
        }
        .validate()
        .is_err()
    );

    let mut pubkey = vec![0x04; P256_UNCOMPRESSED_PUBKEY_LEN];
    EnrollRequest {
        token_id: [1; 16],
        secret: [2; 16],
        node_id: "gw-s3-1".into(),
        dns_names: vec!["gw-s3-1.local".into()],
        ip_addrs: vec!["127.0.0.1".into()],
        pubkey_sec1: pubkey.clone(),
        pop_signature: vec![0x30; 70],
    }
    .validate()?;

    pubkey[0] = 0x02;
    assert!(
        EnrollRequest {
            token_id: [1; 16],
            secret: [2; 16],
            node_id: "gw-s3-1".into(),
            dns_names: vec![],
            ip_addrs: vec![],
            pubkey_sec1: pubkey,
            pop_signature: vec![0x30; 70],
        }
        .validate()
        .is_err()
    );

    let group_id = ReplicaGroupId([0xaa; 16]);
    let target_replica = ReplicaId([0xbb; 16]);
    assert!(
        ForceRecoverRequest {
            group_id,
            target_replica,
            confirm_subquorum_recovery: false,
            actor: "ops".into(),
            reason: "break glass".into(),
        }
        .validate()
        .is_err()
    );
    ForceRecoverRequest {
        group_id,
        target_replica,
        confirm_subquorum_recovery: true,
        actor: "ops".into(),
        reason: "break glass".into(),
    }
    .validate()?;

    let rec = ReplicaGroupRecord {
        group_id,
        leader_replica: target_replica,
        term: AuthorityTerm(2),
        members: vec![target_replica],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    assert!(!rec.sub_quorum_fail_closed);
    rec.validate()?;
    Ok(())
}

#[test]
fn scale_control_plane_dtos_and_hierarchy_metadata_validate() -> Result<()> {
    use crate::agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    };
    use crate::replication::{ErasurePolicy, ErasureScheme, ReplicaRole};
    use std::collections::BTreeMap;

    let mut labels = BTreeMap::new();
    labels.insert("rack".into(), "rack-a1".into());

    let replica_id = ReplicaId([1u8; 16]);
    let status = AgentStatus {
        replica_id,
        pool_id: "pool-1".into(),
        node_id: "node-1".into(),
        rack: "rack-a1".into(),
        node_state: NodeState::Degraded,
        role: ReplicaRole::Primary,
        group_id: Some(ReplicaGroupId([2u8; 16])),
        last_term: AuthorityTerm(1),
        last_order: 10,
        committed_order: 10,
        applied_order: 10,
        generation: 1,
        uptime_secs: 60,
        version: "0.1.0".into(),
        disk: DiskGcStats::default(),
        memory: ElasticMemoryStats::default(),
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        in_flight_maintenance: vec![MaintenanceKind::AutoSealer, MaintenanceKind::Scrub],
    };

    let hb = HeartbeatRequest {
        status,
        in_flight_maintenance: vec![MaintenanceKind::AutoSealer],
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels: labels.clone(),
        primary_affinity: Some(100),
    };
    hb.validate()?;

    let agent = AgentRecord {
        replica_id,
        pool_id: "pool-1".into(),
        node_id: "node-1".into(),
        rack: "rack-a1".into(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: NodeState::Degraded,
        last_heartbeat_ms: 1_700_000_000_000,
        last_status: None,
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels,
        primary_affinity: Some(100),
    };
    agent.validate()?;

    let epoch_map = ClusterMapEpoch {
        epoch: 4,
        revision: 99,
        min_term: 2,
        agents: vec![agent.clone()],
        unavailable_replicas: vec![ReplicaId([3u8; 16])],
    };
    epoch_map.validate()?;

    let delta = TopologyDelta {
        from_revision: 98,
        to_revision: 99,
        epoch: 4,
        upserted_agents: vec![agent],
        removed_agents: vec![],
        upserted_groups: vec![],
        removed_groups: vec![],
        unavailable_replicas: vec![],
        requires_full_resync: false,
    };
    delta.validate()?;

    WatchTopologyDeltaRequest {
        since_revision: 98,
        wait_timeout_ms: 5_000,
        max_delta_entries: Some(128),
    }
    .validate()?;
    assert!(
        WatchTopologyDeltaRequest {
            since_revision: 98,
            wait_timeout_ms: MAX_DISCOVER_WAIT_MS + 1,
            max_delta_entries: None,
        }
        .validate()
        .is_err()
    );

    let reply = WatchTopologyDeltaReply {
        revision: 99,
        epoch: 4,
        leader_id: replica_id,
        leader_addr: "10.0.0.1:7443".into(),
        delta: Some(delta),
        full_snapshot: None,
    };
    let reply_json = serde_json::to_string(&reply).unwrap();
    assert_eq!(
        serde_json::from_str::<WatchTopologyDeltaReply>(&reply_json).unwrap(),
        reply
    );

    AggregatedLivenessReport {
        reporter_node_id: "node-1".into(),
        reported_at_ms: 1_700_000_000_000,
        dead_nodes: vec!["node-99".into()],
        alive_nodes: vec!["node-2".into()],
        degraded_nodes: vec!["node-3".into()],
    }
    .validate()?;

    PlacementPolicyRecord {
        policy_id: "default".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        tier1_replicas: Some(3),
        failure_domain: Some("zone".into()),
        required_zone: Some("us-east-1a".into()),
        preferred_media_class: Some("nvme".into()),
        single_node_disk_ec: false,
        updated_at_ms: 1_700_000_000_000,
    }
    .validate()?;

    DrainNodeRequest {
        target_node_id: "node-1".into(),
        timeout_ms: 30_000,
        reason: "kernel upgrade".into(),
        force: false,
    }
    .validate()?;

    let drain_reply = DrainNodeReply {
        target_node_id: "node-1".into(),
        accepted: true,
        node_state: NodeState::Draining,
        evacuated_groups: 4,
        remaining_groups: 0,
        detail: "evacuation complete".into(),
    };
    let drain_json = serde_json::to_string(&drain_reply).unwrap();
    assert_eq!(
        serde_json::from_str::<DrainNodeReply>(&drain_json).unwrap(),
        drain_reply
    );
    Ok(())
}

#[test]
fn admin_op_kind_decision_ai_control_variants_validate_and_roundtrip() -> Result<()> {
    let scrub_op = AdminOpKind::AdjustScrubIops {
        target_node_id: "node-03".into(),
        iops_limit: 5_000,
    };
    assert_eq!(scrub_op.action_name(), "scrub_iops_set");
    assert_eq!(scrub_op.target_label(), "node-03");
    scrub_op.validate()?;
    let scrub_json = serde_json::to_string(&scrub_op).unwrap();
    assert_eq!(
        serde_json::from_str::<AdminOpKind>(&scrub_json).unwrap(),
        scrub_op
    );

    assert!(
        AdminOpKind::AdjustScrubIops {
            target_node_id: "".into(),
            iops_limit: 5_000,
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminOpKind::AdjustScrubIops {
            target_node_id: "node-03".into(),
            iops_limit: MIN_SCRUB_IOPS - 1,
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminOpKind::AdjustScrubIops {
            target_node_id: "node-03".into(),
            iops_limit: MAX_SCRUB_IOPS + 1,
        }
        .validate()
        .is_err()
    );

    let throttle_op = AdminOpKind::SetRebalanceThrottle {
        target: "az-a".into(),
        mbps: 120,
    };
    assert_eq!(throttle_op.action_name(), "rebalance_throttle_set");
    assert_eq!(throttle_op.target_label(), "az-a");
    throttle_op.validate()?;
    let throttle_json = serde_json::to_string(&throttle_op).unwrap();
    assert_eq!(
        serde_json::from_str::<AdminOpKind>(&throttle_json).unwrap(),
        throttle_op
    );

    assert!(
        AdminOpKind::SetRebalanceThrottle {
            target: "".into(),
            mbps: 120,
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminOpKind::SetRebalanceThrottle {
            target: "az-a".into(),
            mbps: MIN_REBALANCE_MBPS - 1,
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminOpKind::SetRebalanceThrottle {
            target: "az-a".into(),
            mbps: MAX_REBALANCE_MBPS + 1,
        }
        .validate()
        .is_err()
    );

    let drain_rack_op = AdminOpKind::DrainRack {
        rack_id: "rack-a1".into(),
        reason: "switch replacement".into(),
    };
    assert_eq!(drain_rack_op.action_name(), "rack_drain");
    assert_eq!(drain_rack_op.target_label(), "rack-a1");
    drain_rack_op.validate()?;
    let rack_json = serde_json::to_string(&drain_rack_op).unwrap();
    assert_eq!(
        serde_json::from_str::<AdminOpKind>(&rack_json).unwrap(),
        drain_rack_op
    );

    assert!(
        AdminOpKind::DrainRack {
            rack_id: "".into(),
            reason: "bad".into(),
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminOpKind::DrainRack {
            rack_id: "rack-a1".into(),
            reason: "x".repeat(crate::agent::MAX_AGENT_REASON_BYTES + 1),
        }
        .validate()
        .is_err()
    );
    Ok(())
}
