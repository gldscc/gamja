use super::*;
use contracts::replication::{ShardDigest, ShardPlacement, StripeState};

fn replica(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn group(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn segment(n: u8) -> SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    SegmentId(b)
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
fn quorum_placement_enforces_strict_node_and_device_disjointness_and_order_independence()
-> Result<()> {
    let targets = vec![
        target(1, "node-a", Some("rack-1"), &["nvme-1"]),
        target(2, "node-a", Some("rack-1"), &["nvme-2"]), // same node as 1
        target(3, "node-b", Some("rack-2"), &["shared-san"]),
        target(4, "node-c", Some("rack-3"), &["shared-san"]), // shares backing device with 3!
        target(5, "node-d", Some("rack-3"), &["nvme-5"]),
    ];
    let plan = plan_quorum_group(group(7), 3, 1 << 30, &targets)?;
    assert_eq!(plan.quorum_size, 2);
    assert_eq!(plan.members.len(), 3);
    assert_eq!(plan.primary, plan.members[0].replica);

    let nodes: BTreeSet<_> = plan.members.iter().map(|m| m.node.as_str()).collect();
    let devices: Vec<_> = plan
        .members
        .iter()
        .flat_map(|m| m.backing_devices.iter().map(String::as_str))
        .collect();
    let unique_devices: BTreeSet<_> = devices.iter().copied().collect();
    assert_eq!(nodes.len(), 3);
    assert_eq!(devices.len(), unique_devices.len());

    // Order independence: reversing input yields identical plan.
    let mut reversed = targets.clone();
    reversed.reverse();
    assert_eq!(plan_quorum_group(group(7), 3, 1 << 30, &reversed)?, plan);

    // Removing node-d leaves only 2 disjoint device sets (node-a + one of {node-b, node-c}) -> fail closed!
    let insufficient = targets[..4].to_vec();
    assert!(matches!(
        plan_quorum_group(group(7), 3, 1 << 30, &insufficient),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn stripe_placement_spreads_across_racks_and_excludes_unhealthy_and_draining() -> Result<()> {
    let mut targets = Vec::new();
    for i in 1..=18u8 {
        let rack = format!("rack-{}", (i - 1) % 4);
        let mut t = target(i, &format!("node-{i}"), Some(&rack), &[&format!("dev-{i}")]);
        if i == 17 {
            t.unhealthy = true;
        }
        if i == 18 {
            t.draining = true;
        }
        targets.push(t);
    }

    let plan = plan_erasure_stripe(
        segment(42),
        ErasureScheme::LRC_12_2_2,
        4 << 20,
        &targets,
        &BTreeSet::new(),
    )?;
    assert_eq!(plan.placements.len(), 16);
    assert!(
        plan.placements
            .iter()
            .all(|p| p.target.replica != replica(17) && p.target.replica != replica(18))
    );

    let mut rack_counts = BTreeMap::<&str, usize>::new();
    let mut nodes = BTreeSet::new();
    for (idx, p) in plan.placements.iter().enumerate() {
        assert_eq!(usize::from(p.shard_index), idx);
        assert!(nodes.insert(p.target.node.as_str()));
        *rack_counts
            .entry(p.target.rack.as_deref().unwrap())
            .or_default() += 1;
    }
    // 16 shards across 4 racks -> balanced 4 per rack!
    assert_eq!(rack_counts.len(), 4);
    assert!(rack_counts.values().all(|&c| c == 4));
    Ok(())
}

#[test]
fn shard_replacement_preserves_surviving_node_and_device_disjointness() -> Result<()> {
    let mut targets = vec![
        target(1, "node-a", Some("rack-1"), &["dev-a"]),
        target(2, "node-b", Some("rack-2"), &["dev-b"]),
        target(3, "node-c", Some("rack-3"), &["dev-c"]),
        target(4, "node-a", Some("rack-1"), &["dev-a2"]), // collides on node-a with surviving shard 0
        target(5, "node-e", Some("rack-4"), &["dev-b"]), // collides on dev-b with surviving shard 1
        target(6, "node-f", Some("rack-4"), &["dev-f"]), // only fully disjoint healthy replacement
    ];
    targets[2].unhealthy = true; // node-c is down

    let d = ShardDigest::from_bytes(b"data");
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
            ShardPlacement {
                shard_index: 0,
                replica: replica(1),
                node: "node-a".into(),
                digest: d,
            },
            ShardPlacement {
                shard_index: 1,
                replica: replica(2),
                node: "node-b".into(),
                digest: d,
            },
            ShardPlacement {
                shard_index: 2,
                replica: replica(3),
                node: "node-c".into(),
                digest: d,
            },
        ],
        state: StripeState::Sealed,
        hot_local_released: true,
    };

    let replacements = plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new())?;
    assert_eq!(replacements.len(), 1);
    assert_eq!(replacements[0].shard_index, 2);
    assert_eq!(replacements[0].target.replica, replica(6));
    assert_eq!(replacements[0].target.node, "node-f");

    // Remove node-f -> fails closed instead of violating node-a or dev-b disjointness!
    targets.pop();
    assert!(matches!(
        plan_shard_replacement(&manifest, &[2], &targets, &BTreeSet::new()),
        Err(Error::ResourceExhausted(_))
    ));

    // JSON entrypoints roundtrip quorum and stripe plans cleanly (including legacy JSON without new fields).
    let json_targets = vec![
        target(1, "node-a", Some("rack-1"), &["d1"]),
        target(2, "node-b", Some("rack-2"), &["d2"]),
        target(3, "node-c", Some("rack-3"), &["d3"]),
    ];
    let quorum_plan = plan_quorum_bytes(
        &serde_json::to_vec(&QuorumPlanRequest {
            group: group(1),
            replica_count: 3,
            required_bytes: 1024,
            targets: json_targets.clone(),
            policy: PlacementPolicy::default(),
        })
        .unwrap(),
    )?;
    assert_eq!((quorum_plan.members.len(), quorum_plan.quorum_size), (3, 2));
    let stripe_plan = plan_stripe_bytes(
        &serde_json::to_vec(&StripePlanRequest {
            segment: segment(2),
            scheme: ErasureScheme::RS_2_1,
            segment_bytes: 64 << 20,
            targets: json_targets,
            exclude_replicas: BTreeSet::new(),
            policy: PlacementPolicy::default(),
        })
        .unwrap(),
    )?;
    assert_eq!(
        (stripe_plan.placements.len(), stripe_plan.shard_bytes),
        (3, 32 << 20)
    );

    // Legacy JSON missing new optional fields deserializes with defaults cleanly.
    let legacy_target: ReplicaTarget = serde_json::from_value(serde_json::json!({
        "replica": replica(1),
        "pool": format!("{:032x}", 1),
        "node": "node-legacy",
        "capacity_bytes": 1024
    }))
    .map_err(|_| Error::InvalidArgument("legacy target parse"))?;
    assert_eq!(legacy_target.media_class, MediaClass::Ssd);
    assert_eq!(legacy_target.tier_role, TierRole::Hybrid);
    assert_eq!(legacy_target.primary_affinity, 100);
    assert!(legacy_target.zone.is_none());
    assert!(legacy_target.labels.is_empty());
    Ok(())
}
