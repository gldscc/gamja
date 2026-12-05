use super::*;
use contracts::replication::{ShardDigest, ShardPlacement, StripeManifest, StripeState};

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

    let d = ShardDigest::from_bytes(b"data");
    let shard = |idx, r, node: &str| ShardPlacement {
        shard_index: idx,
        replica: replica(r),
        node: node.into(),
        digest: d,
    };
    let manifest = StripeManifest {
        version: StripeManifest::VERSION,
        segment: segment(11),
        group: group(1),
        manifest_epoch: 1,
        scheme: ErasureScheme::RS_2_1,
        segment_bytes: 8192,
        shard_bytes: 4096,
        segment_digest: d,
        shards: vec![
            shard(0, 1, "node-a"),
            shard(1, 2, "node-b"),
            shard(2, 3, "node-c"),
        ],
        state: StripeState::Sealed,
        hot_local_released: true,
    };
    let repl = plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new())?;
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
        plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new()),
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
