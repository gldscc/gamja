use super::*;
use crate::ClusterMap;
use contracts::slab::{ShardLoc, SlabId, SlabLoc};

fn b16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
fn replica(n: u8) -> ReplicaId {
    ReplicaId(b16(n))
}
fn group(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(b16(n))
}
fn segment(n: u8) -> SegmentId {
    SegmentId(b16(n))
}

fn target(id: u8, node: &str, rack: Option<&str>, devices: &[&str]) -> ReplicaTarget {
    ReplicaTarget {
        replica: replica(id),
        pool: format!("{id:032x}"),
        node: node.to_owned(),
        zone: None,
        rack: rack.map(str::to_owned),
        backing_devices: devices.iter().map(|s| (*s).to_owned()).collect(),
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

#[test]
fn quorum_and_stripe_enforce_disjointness_rack_balance_and_exclusions() -> Result<()> {
    let targets = vec![
        target(1, "node-a", Some("rack-1"), &["nvme-1"]),
        target(2, "node-a", Some("rack-1"), &["nvme-2"]),
        target(3, "node-b", Some("rack-2"), &["shared-san"]),
        target(4, "node-c", Some("rack-3"), &["shared-san"]),
        target(5, "node-d", Some("rack-3"), &["nvme-5"]),
    ];
    let plan = plan_quorum_group(group(7), 3, 1 << 30, &targets)?;
    assert_eq!(
        (plan.quorum_size, plan.members.len(), plan.primary),
        (2, 3, plan.members[0].replica)
    );
    let nodes: BTreeSet<_> = plan.members.iter().map(|m| m.node.as_str()).collect();
    let devs: Vec<_> = plan
        .members
        .iter()
        .flat_map(|m| m.backing_devices.iter().map(String::as_str))
        .collect();
    assert_eq!(
        (nodes.len(), devs.len()),
        (3, devs.iter().copied().collect::<BTreeSet<_>>().len())
    );

    let mut rev = targets.clone();
    rev.reverse();
    assert_eq!(plan_quorum_group(group(7), 3, 1 << 30, &rev)?, plan);
    assert!(matches!(
        plan_quorum_group(group(7), 3, 1 << 30, &targets[..4]),
        Err(Error::ResourceExhausted(_))
    ));

    // Stripe placement: 16 shards across 4 racks (4 each), excluding unhealthy & draining.
    let mut stripe_targets: Vec<_> = (1..=18u8)
        .map(|i| {
            let rack = format!("rack-{}", (i - 1) % 4);
            let mut t = target(i, &format!("node-{i}"), Some(&rack), &[&format!("dev-{i}")]);
            t.unhealthy = i == 17;
            t.draining = i == 18;
            t
        })
        .collect();
    let splan = plan_erasure_stripe(
        segment(42),
        ErasureScheme::LRC_12_2_2,
        4 << 20,
        &stripe_targets,
        &BTreeSet::new(),
    )?;
    assert_eq!(splan.placements.len(), 16);
    assert!(
        splan
            .placements
            .iter()
            .all(|p| p.target.replica != replica(17) && p.target.replica != replica(18))
    );
    let (mut racks, mut seen) = (BTreeMap::<&str, usize>::new(), BTreeSet::new());
    for (i, p) in splan.placements.iter().enumerate() {
        assert!(usize::from(p.shard_index) == i && seen.insert(p.target.node.as_str()));
        *racks.entry(p.target.rack.as_deref().unwrap()).or_default() += 1;
    }
    assert!(racks.len() == 4 && racks.values().all(|&c| c == 4));
    stripe_targets.clear();
    Ok(())
}

#[test]
fn shard_replacement_and_json_entrypoints() -> Result<()> {
    let mut targets = vec![
        target(1, "node-a", Some("rack-1"), &["dev-a"]),
        target(2, "node-b", Some("rack-2"), &["dev-b"]),
        target(3, "node-c", Some("rack-3"), &["dev-c"]),
        target(4, "node-a", Some("rack-1"), &["dev-a2"]),
        target(5, "node-e", Some("rack-4"), &["dev-b"]),
        target(6, "node-f", Some("rack-4"), &["dev-f"]),
    ];
    targets[2].unhealthy = true;

    let shard = |index, r, node: &str| ShardLoc {
        index,
        replica: b16(r),
        node: node.into(),
    };
    let slab_loc = SlabLoc {
        slab_id: SlabId(11),
        primary_node: "node-a".into(),
        primary_replica: b16(1),
        shards: vec![
            shard(0, 1, "node-a"),
            shard(1, 2, "node-b"),
            shard(2, 3, "node-c"),
        ],
    };
    let repl = plan_shard_replacement(&slab_loc, 4096, 1, &[2], &targets, &BTreeSet::new())?;
    let map = ClusterMap::build(1, targets.clone(), BTreeMap::new())?;
    let policy = PlacementPolicy::default();
    let excluded = BTreeSet::new();
    assert_eq!(
        plan_shard_replacement_with_policy(
            &slab_loc,
            4096,
            1,
            &[2],
            targets.clone(),
            &excluded,
            &policy,
        )?,
        map.plan_replacement(&slab_loc, 4096, 1, &[2], &policy, &excluded)?
    );
    assert_eq!(repl.len(), 1);
    assert_eq!(
        (
            repl[0].shard_index,
            repl[0].target.replica,
            repl[0].target.node.as_str()
        ),
        (2, replica(6), "node-f")
    );

    targets.pop();
    assert!(matches!(
        plan_shard_replacement(&slab_loc, 4096, 1, &[2], targets, &BTreeSet::new()),
        Err(Error::ResourceExhausted(_))
    ));

    let jt = vec![
        target(1, "node-a", Some("rack-1"), &["d1"]),
        target(2, "node-b", Some("rack-2"), &["d2"]),
        target(3, "node-c", Some("rack-3"), &["d3"]),
    ];
    let qp = plan_quorum_bytes(
        &serde_json::to_vec(&QuorumPlanRequest {
            group: group(1),
            replica_count: 3,
            required_bytes: 1024,
            targets: jt.clone(),
            policy: PlacementPolicy::default(),
        })
        .unwrap(),
    )?;
    assert_eq!((qp.members.len(), qp.quorum_size), (3, 2));
    let sp = plan_stripe_bytes(
        &serde_json::to_vec(&StripePlanRequest {
            segment: segment(2),
            scheme: ErasureScheme::RS_2_1,
            segment_bytes: 64 << 20,
            targets: jt,
            exclude_replicas: BTreeSet::new(),
            policy: PlacementPolicy::default(),
        })
        .unwrap(),
    )?;
    assert_eq!((sp.placements.len(), sp.shard_bytes), (3, 32 << 20));

    let legacy: ReplicaTarget = serde_json::from_value(serde_json::json!({
        "replica": replica(1), "pool": format!("{:032x}", 1), "node": "node-legacy", "capacity_bytes": 1024
    })).map_err(|_| Error::InvalidArgument("legacy target parse".into()))?;
    assert_eq!(
        (
            legacy.media_class,
            legacy.tier_role,
            legacy.primary_affinity
        ),
        (MediaClass::Ssd, TierRole::Hybrid, 100)
    );
    assert!(legacy.zone.is_none() && legacy.labels.is_empty());
    Ok(())
}

#[test]
fn local_replica_target_sets_canonical_defaults_and_validates_boundaries() {
    let rep = replica(7);
    let pool_id = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc,
        0xfe,
    ];
    let capacity_bytes = 64 << 20;

    let local = ReplicaTarget::local(rep, &pool_id, capacity_bytes);
    assert_eq!(local.replica, rep);
    assert_eq!(local.pool, "0123456789abcdef1032547698badcfe");
    assert_eq!(local.node, "local");
    assert_eq!(local.zone, None);
    assert_eq!(local.rack, None);
    assert!(local.backing_devices.is_empty());
    assert_eq!(local.capacity_bytes, capacity_bytes);
    assert_eq!(local.unavailable_bytes, 0);
    assert_eq!(local.weight, 1);
    assert_eq!(local.media_class, MediaClass::Nvme);
    assert_eq!(local.tier_role, TierRole::Hot);
    assert!(local.labels.is_empty());
    assert_eq!(local.primary_affinity, default_primary_affinity());
    assert!(!local.draining);
    assert!(!local.unhealthy);
    assert_eq!(local.free_bytes(), capacity_bytes);
    assert!(local.validate().is_ok());

    // Minimum positive capacity boundary passes validation.
    assert!(ReplicaTarget::local(rep, &pool_id, 1).validate().is_ok());

    // Failure paths: zero capacity, zero pool ID, and zero replica ID are rejected.
    assert!(matches!(
        ReplicaTarget::local(rep, &pool_id, 0).validate(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReplicaTarget::local(rep, &[0u8; 16], capacity_bytes).validate(),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReplicaTarget::local(ReplicaId([0u8; 16]), &pool_id, capacity_bytes).validate(),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn cluster_map_snapshot_clones_share_allocations_at_inventory_bounds() -> Result<()> {
    // Safe, deterministic allocation-identity proof rather than a wall-clock budget.
    // A clone contains only one Arc handle, and every allocation exposed through the
    // snapshot (including all nested target metadata and override lists) stays shared.
    assert_eq!(size_of::<ClusterMap>(), size_of::<std::sync::Arc<()>>());
    for count in [1, 10_000, MAX_REPLICATION_TARGETS] {
        let mut targets = Vec::with_capacity(count);
        let mut overrides = BTreeMap::new();
        for i in 1..=count {
            let id = (i as u128).to_be_bytes();
            let mut t = ReplicaTarget::local(ReplicaId(id), &id, 1 << 30);
            t.node = format!("node-{i}");
            t.zone = Some(format!("zone-{}", i % 4));
            t.rack = Some(format!("rack-{}", i % 16));
            t.backing_devices = vec![format!("dev-{i}")];
            t.labels.insert("tier".into(), "fast".into());
            overrides.insert(ReplicaGroupId(id), vec![t.replica]);
            targets.push(t);
        }
        let inventory = targets.as_ptr();
        let override_members = overrides[&group(1)].as_ptr();
        let map = ClusterMap::build(7, targets, overrides)?;
        assert_eq!(map.targets().as_ptr(), inventory);
        assert_eq!(map.overrides()[&group(1)].as_ptr(), override_members);

        let policy = PlacementPolicy::default();
        let unassigned_group = ReplicaGroupId([255; 16]);
        let automatic = map.plan_quorum(unassigned_group, 1, 1, &policy)?;
        let explicit = map.plan_quorum(group(1), 1, 1, &policy)?;
        let snapshots: [ClusterMap; 16] = std::array::from_fn(|_| map.clone());
        for snapshot in &snapshots {
            assert_eq!(snapshot.epoch(), 7);
            assert!(std::ptr::eq(snapshot.targets(), map.targets()));
            assert!(std::ptr::eq(snapshot.overrides(), map.overrides()));
            assert!(std::ptr::eq(snapshot.tree(), map.tree()));
        }
        // Releasing the original revision must not invalidate any cached snapshot.
        drop(map);
        let snapshot = &snapshots[0];
        assert_eq!(
            snapshot.plan_quorum(unassigned_group, 1, 1, &policy)?,
            automatic
        );
        assert_eq!(snapshot.plan_quorum(group(1), 1, 1, &policy)?, explicit);
        assert_eq!(explicit.members[0].replica, replica(1));

        // A published replacement has a distinct epoch and allocation; readers of an
        // older snapshot retain its exact target state and override behavior.
        let mut changed = snapshot.targets()[0].clone();
        changed.unhealthy = true;
        let replacement = ClusterMap::build(
            8,
            vec![changed],
            BTreeMap::from([(group(1), vec![replica(1)])]),
        )?;
        assert_eq!(replacement.epoch(), 8);
        assert!(!std::ptr::eq(replacement.targets(), snapshot.targets()));
        assert!(matches!(
            replacement.plan_quorum(group(1), 1, 1, &policy),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(snapshot.plan_quorum(group(1), 1, 1, &policy)?, explicit);
    }
    Ok(())
}

#[test]
fn owned_and_json_assignment_plans_match_cached_map() -> Result<()> {
    let mut targets = vec![
        target(1, "node-a", Some("rack-a"), &["dev-a"]),
        target(2, "node-b", Some("rack-b"), &["dev-b"]),
        target(3, "node-c", Some("rack-c"), &["dev-c"]),
        target(4, "node-d", Some("rack-d"), &["dev-d"]),
    ];
    for t in &mut targets {
        t.labels.insert("tier".into(), "fast".into());
    }
    let policy = PlacementPolicy {
        required_labels: BTreeMap::from([("tier".into(), "fast".into())]),
        ..PlacementPolicy::default()
    };
    let map = ClusterMap::build(1, targets.clone(), BTreeMap::new())?;
    let mut quorum = QuorumPlanRequest {
        group: group(8),
        replica_count: 3,
        required_bytes: 1024,
        targets: targets.clone(),
        policy: policy.clone(),
    };
    let expected = map.plan_quorum(
        quorum.group,
        quorum.replica_count,
        quorum.required_bytes,
        &policy,
    )?;
    assert_eq!(
        plan_quorum_group_with_policy(
            quorum.group,
            quorum.replica_count,
            quorum.required_bytes,
            targets.clone(),
            &policy,
        )?,
        expected
    );
    assert_eq!(
        plan_quorum_bytes(&serde_json::to_vec(&quorum).unwrap())?,
        expected
    );

    let mut stripe = StripePlanRequest {
        segment: segment(9),
        scheme: ErasureScheme::RS_2_1,
        segment_bytes: 2048,
        targets,
        exclude_replicas: BTreeSet::from([replica(4)]),
        policy,
    };
    let shard_bytes = stripe.scheme.shard_bytes_for(stripe.segment_bytes)?;
    let expected = map.plan_stripe(
        stripe.segment,
        stripe.scheme,
        shard_bytes,
        &stripe.policy,
        &stripe.exclude_replicas,
    )?;
    assert_eq!(
        plan_stripe_with_policy(
            stripe.segment,
            stripe.scheme,
            shard_bytes,
            stripe.targets.clone(),
            &stripe.exclude_replicas,
            &stripe.policy,
        )?,
        expected
    );
    assert_eq!(
        plan_stripe_bytes(&serde_json::to_vec(&stripe).unwrap())?,
        expected
    );

    // Insufficient eligible capacity and invalid inventory still fail closed after
    // transferring ownership of the parsed target vector.
    stripe.exclude_replicas.insert(replica(3));
    assert!(matches!(
        plan_stripe_bytes(&serde_json::to_vec(&stripe).unwrap()),
        Err(Error::ResourceExhausted(_))
    ));
    quorum.targets.clear();
    assert!(matches!(
        plan_quorum_bytes(&serde_json::to_vec(&quorum).unwrap()),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
