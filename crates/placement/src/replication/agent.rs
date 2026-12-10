//! Canonical `AgentRecord` -> `ReplicaTarget` translation shared by controller and agent.

use super::{
    MAX_REPLICATION_TARGETS, MediaClass, ReplicaTarget, TierRole, default_primary_affinity,
};
use contracts::{agent::NodeState, controller::AgentRecord};
use model::{Error, Result};
use std::collections::BTreeSet;

/// Canonical conservative capacity placeholder (`100 GiB`) used when an
/// `AgentRecord` has not yet reported a nonzero disk capacity.
pub const UNKNOWN_AGENT_CAPACITY_BYTES: u64 = 100 << 30;

/// Canonical placement availability derived from an agent's `NodeState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetAvailability {
    pub draining: bool,
    pub unhealthy: bool,
}

/// Explicit role-specific availability signals supplied by a caller when
/// translating `AgentRecord` into `ReplicaTarget`.
///
/// Only availability signals external to `AgentRecord` (such as an agent's
/// cluster-map epoch unavailable replica list) are parameterized here;
/// identity, topology, media, tier, capacity, and `NodeState` rules remain
/// canonical.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AgentTargetOptions {
    /// Additional caller-observed unavailability signal (ORed into `unhealthy`).
    pub force_unhealthy: bool,
}

/// Classify an agent's `NodeState` into canonical placement availability flags.
#[must_use]
pub const fn classify_node_state(state: NodeState) -> TargetAvailability {
    match state {
        NodeState::Active => TargetAvailability {
            draining: false,
            unhealthy: false,
        },
        NodeState::Cordoned | NodeState::Draining => TargetAvailability {
            draining: true,
            unhealthy: false,
        },
        NodeState::Degraded | NodeState::Maintenance | NodeState::Fenced => TargetAvailability {
            draining: false,
            unhealthy: true,
        },
    }
}

/// Resolve the canonical placement pool identifier for an `AgentRecord`.
///
/// Uses `agent.pool_id` when it is a valid nonzero 32-character lowercase hex
/// UUID; otherwise falls back deterministically to `agent.replica_id.to_hex()`.
#[must_use]
pub fn canonical_agent_pool_id(agent: &AgentRecord) -> String {
    if model::hex::parse_nonzero_u128_lower(&agent.pool_id).is_some() {
        agent.pool_id.clone()
    } else {
        agent.replica_id.to_hex()
    }
}

/// Translate one `AgentRecord` into a validated canonical `ReplicaTarget`.
///
/// - Missing `media_class` / `tier_role` / `primary_affinity` resolve to
///   `MediaClass::default()` (`Ssd`), `TierRole::default()` (`Hybrid`), and
///   `default_primary_affinity()` (`100`).
/// - Present but unknown `media_class` / `tier_role` strings fail closed with
///   `Error::InvalidArgument`.
/// - Missing `last_status` or zero `disk.capacity_bytes` resolves to
///   [`UNKNOWN_AGENT_CAPACITY_BYTES`], with `unavailable_bytes` clamped to
///   `capacity_bytes`.
/// - `NodeState` maps via [`classify_node_state`], ORed with
///   `options.force_unhealthy`.
pub fn replica_target_from_agent(
    agent: &AgentRecord,
    options: AgentTargetOptions,
) -> Result<ReplicaTarget> {
    let media_class = match agent.media_class.as_deref() {
        Some(raw) => MediaClass::parse_str(raw)?,
        None => MediaClass::default(),
    };
    let tier_role = match agent.tier_role.as_deref() {
        Some(raw) => TierRole::parse_str(raw)?,
        None => TierRole::default(),
    };
    let capacity_bytes = agent
        .last_status
        .as_ref()
        .map(|s| s.disk.capacity_bytes)
        .filter(|&c| c > 0)
        .unwrap_or(UNKNOWN_AGENT_CAPACITY_BYTES);
    let unavailable_bytes = agent
        .last_status
        .as_ref()
        .map_or(0, |s| s.disk.committed_bytes)
        .min(capacity_bytes);
    let availability = classify_node_state(agent.node_state);
    let target = ReplicaTarget {
        replica: agent.replica_id,
        pool: canonical_agent_pool_id(agent),
        node: agent.node_id.clone(),
        zone: agent.zone.clone(),
        rack: (!agent.rack.is_empty()).then(|| agent.rack.clone()),
        backing_devices: Vec::new(),
        capacity_bytes,
        unavailable_bytes,
        weight: 1,
        media_class,
        tier_role,
        labels: agent.labels.clone(),
        primary_affinity: agent
            .primary_affinity
            .unwrap_or_else(default_primary_affinity),
        draining: availability.draining,
        unhealthy: availability.unhealthy || options.force_unhealthy,
    };
    target.validate()?;
    Ok(target)
}

/// Assign unique pool IDs in inventory order, falling back to the replica ID
/// when records share a pool. Callers must put canonical targets before any
/// topology-only placeholders so placeholders cannot change live assignments.
/// A duplicate replica or exhausted pool fallback invalidates the inventory;
/// no target may be silently omitted to resolve either conflict.
pub fn assign_unique_target_pools(targets: &mut [ReplicaTarget]) -> Result<()> {
    if targets.len() > MAX_REPLICATION_TARGETS {
        return Err(Error::InvalidArgument(
            "replication target inventory exceeds maximum size".into(),
        ));
    }
    let mut seen_pools = BTreeSet::new();
    let mut seen_replicas = BTreeSet::new();
    for target in targets {
        target.validate()?;
        if !seen_replicas.insert(target.replica) {
            return Err(Error::InvalidArgument(
                "duplicate replica in replication target inventory".into(),
            ));
        }
        if !seen_pools.insert(target.pool.clone()) {
            target.pool = target.replica.to_hex();
            if !seen_pools.insert(target.pool.clone()) {
                return Err(Error::InvalidArgument(
                    format!("pool ID and replica fallback collide for {}", target.pool).into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        agent::{AgentStatus, DiskGcStats},
        replication::{ReplicaId, ReplicaRole},
    };
    use std::collections::BTreeMap;

    fn sample_agent(id: u8) -> AgentRecord {
        AgentRecord {
            replica_id: ReplicaId([id; 16]),
            pool_id: format!("{id:032x}"),
            node_id: format!("node-{id}"),
            rack: format!("rack-{id}"),
            rpc_addr: format!("127.0.0.1:{}", 27000 + u16::from(id)),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: Some("az-a".into()),
            media_class: Some("NVMe".into()),
            tier_role: Some("HoT".into()),
            labels: BTreeMap::from([("env".into(), "prod".into())]),
            primary_affinity: Some(80),
        }
    }

    fn status_with_disk(capacity_bytes: u64, committed_bytes: u64) -> AgentStatus {
        let mut status: AgentStatus = serde_json::from_str(
            r#"{
                "replica_id":"01010101010101010101010101010101",
                "pool_id":"01010101010101010101010101010101",
                "node_id":"node-1",
                "rack":"rack-1",
                "node_state":"active",
                "role":"primary",
                "group_id":"02020202020202020202020202020202",
                "last_term":1,
                "last_order":1,
                "committed_order":1,
                "applied_order":1,
                "generation":1,
                "uptime_secs":1,
                "version":"0.1.0",
                "rpc_addr":"127.0.0.1:27001",
                "disk":{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0},
                "memory":{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0},
                "activity":{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}
            }"#,
        )
        .expect("valid sample AgentStatus JSON");
        status.disk = DiskGcStats {
            capacity_bytes,
            committed_bytes,
            ..DiskGcStats::default()
        };
        status
    }

    #[test]
    fn translates_valid_record_case_insensitively_and_clamps_committed_bytes() -> Result<()> {
        let mut agent = sample_agent(1);
        agent.last_status = Some(status_with_disk(500 << 20, 900 << 20));

        let target = replica_target_from_agent(&agent, AgentTargetOptions::default())?;
        assert_eq!(target.replica, ReplicaId([1; 16]));
        assert_eq!(target.pool, format!("{:032x}", 1));
        assert_eq!(target.node, "node-1");
        assert_eq!(target.zone.as_deref(), Some("az-a"));
        assert_eq!(target.rack.as_deref(), Some("rack-1"));
        assert_eq!(target.capacity_bytes, 500 << 20);
        assert_eq!(target.unavailable_bytes, 500 << 20);
        assert_eq!(target.media_class, MediaClass::Nvme);
        assert_eq!(target.tier_role, TierRole::Hot);
        assert_eq!(target.primary_affinity, 80);
        assert!(!target.draining);
        assert!(!target.unhealthy);
        Ok(())
    }

    #[test]
    fn missing_metadata_and_capacity_use_canonical_defaults() -> Result<()> {
        let mut agent = sample_agent(2);
        agent.pool_id = "non-hex-pool".into();
        agent.rack.clear();
        agent.zone = None;
        agent.media_class = None;
        agent.tier_role = None;
        agent.primary_affinity = None;
        agent.last_status = Some(status_with_disk(0, 128 << 20));

        let target = replica_target_from_agent(&agent, AgentTargetOptions::default())?;
        assert_eq!(target.pool, agent.replica_id.to_hex());
        assert_eq!(target.zone, None);
        assert_eq!(target.rack, None);
        assert_eq!(target.media_class, MediaClass::Ssd);
        assert_eq!(target.tier_role, TierRole::Hybrid);
        assert_eq!(target.primary_affinity, default_primary_affinity());
        assert_eq!(target.capacity_bytes, UNKNOWN_AGENT_CAPACITY_BYTES);
        assert_eq!(target.unavailable_bytes, 128 << 20);
        Ok(())
    }

    #[test]
    fn unknown_metadata_and_invalid_bounds_fail_closed() {
        let mut bad_media = sample_agent(3);
        bad_media.media_class = Some("tape".into());
        assert!(replica_target_from_agent(&bad_media, AgentTargetOptions::default()).is_err());

        let mut empty_media = sample_agent(3);
        empty_media.media_class = Some(String::new());
        assert!(replica_target_from_agent(&empty_media, AgentTargetOptions::default()).is_err());

        let mut bad_tier = sample_agent(3);
        bad_tier.tier_role = Some("warm".into());
        assert!(replica_target_from_agent(&bad_tier, AgentTargetOptions::default()).is_err());

        let mut bad_affinity = sample_agent(3);
        bad_affinity.primary_affinity = Some(101);
        assert!(replica_target_from_agent(&bad_affinity, AgentTargetOptions::default()).is_err());

        let mut zero_replica = sample_agent(3);
        zero_replica.replica_id = ReplicaId([0; 16]);
        assert!(replica_target_from_agent(&zero_replica, AgentTargetOptions::default()).is_err());
    }

    #[test]
    fn classifies_all_node_states_and_force_unhealthy_override() -> Result<()> {
        let cases = [
            (NodeState::Active, false, false),
            (NodeState::Cordoned, true, false),
            (NodeState::Draining, true, false),
            (NodeState::Degraded, false, true),
            (NodeState::Maintenance, false, true),
            (NodeState::Fenced, false, true),
        ];
        for (state, expected_draining, expected_unhealthy) in cases {
            let mut agent = sample_agent(4);
            agent.node_state = state;
            let base = replica_target_from_agent(&agent, AgentTargetOptions::default())?;
            assert_eq!(base.draining, expected_draining, "state={state:?}");
            assert_eq!(base.unhealthy, expected_unhealthy, "state={state:?}");

            let forced = replica_target_from_agent(
                &agent,
                AgentTargetOptions {
                    force_unhealthy: true,
                },
            )?;
            assert_eq!(forced.draining, expected_draining, "forced state={state:?}");
            assert!(forced.unhealthy, "forced state={state:?}");
        }
        Ok(())
    }

    #[test]
    fn assign_unique_target_pools_disambiguates_shared_pool_and_rejects_collisions() -> Result<()> {
        let a1 = sample_agent(1);
        let mut a2 = sample_agent(2);
        a2.pool_id = a1.pool_id.clone();

        let t1 = replica_target_from_agent(&a1, AgentTargetOptions::default())?;
        let t2 = replica_target_from_agent(&a2, AgentTargetOptions::default())?;
        let mut targets = [t1.clone(), t2.clone()];
        assign_unique_target_pools(&mut targets)?;
        assert_eq!(targets[0].pool, a1.pool_id);
        assert_eq!(targets[1].pool, a2.replica_id.to_hex());

        let mut duplicate = [t1.clone(), t2.clone(), t2.clone()];
        assert!(assign_unique_target_pools(&mut duplicate).is_err());

        let mut a3 = sample_agent(3);
        a3.pool_id = a2.replica_id.to_hex();
        let t3 = replica_target_from_agent(&a3, AgentTargetOptions::default())?;
        let mut exhausted = [t1, t3, t2];
        assert!(assign_unique_target_pools(&mut exhausted).is_err());
        Ok(())
    }
}
