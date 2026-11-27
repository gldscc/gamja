use super::*;
use placement::{MediaClass, TierRole, default_primary_affinity};

fn make_node_target(id: u8, node: &str, devices: &[&str]) -> ReplicaTarget {
    let mut rep = [0u8; 16];
    rep[15] = id;
    ReplicaTarget {
        replica: ReplicaId(rep),
        pool: format!("{id:032x}"),
        node: node.to_owned(),
        zone: None,
        rack: Some(format!("rack-{}", id % 3)),
        backing_devices: devices.iter().map(|d| (*d).to_owned()).collect(),
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::Nvme,
        tier_role: TierRole::Hot,
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

fn make_nodes(count: usize) -> Vec<ReplicaTarget> {
    (1..=count)
        .map(|i| make_node_target(i as u8, &format!("node-{i:02}"), &[&format!("nvme-{i:02}")]))
        .collect()
}

#[test]
fn auto_policy_scales_tier1_and_tier2_across_cluster_sizes() {
    for nodes in [1usize, 2] {
        let targets = make_nodes(nodes);
        let decision = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &targets, false, None);
        assert_eq!(decision.resolution.tier1_replicas, nodes);
        assert_eq!(decision.resolution.tier2_scheme, None);
        assert!(!decision.resolution.single_node_disk_ec);
        assert!(decision.resolution.upgrade_blocked_reason.is_none());
        assert!(decision.events.is_empty());
    }

    for (nodes, expected_scheme) in [
        (3usize, ErasureScheme::RS_2_1),
        (5, ErasureScheme::RS_2_1),
        (6, ErasureScheme::RS_4_2),
        (9, ErasureScheme::RS_4_2),
        (10, ErasureScheme::RS_8_2),
        (15, ErasureScheme::RS_8_2),
        (16, ErasureScheme::LRC_12_2_2),
        (20, ErasureScheme::LRC_12_2_2),
    ] {
        let targets = make_nodes(nodes);
        let decision = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &targets, false, None);
        assert_eq!(decision.resolution.tier1_replicas, 3);
        assert_eq!(decision.resolution.tier2_scheme, Some(expected_scheme));
        assert!(decision.resolution.upgrade_blocked_reason.is_none());
        assert_eq!(decision.events.len(), 1);
        assert_eq!(decision.events[0].event_type, "placement.scheme_upgraded");
        assert_eq!(decision.events[0].severity, EventSeverity::Info);
        assert!(decision.events[0].validate().is_ok());
    }

    // Same scheme as floor emits no redundant upgrade event.
    let targets6 = make_nodes(6);
    let steady = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &targets6,
        false,
        Some(ErasureScheme::RS_4_2),
    );
    assert_eq!(steady.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
    assert!(steady.events.is_empty());

    // Upgrade from RS(4,2) -> RS(8,2) -> LRC(12,2,2) emits upgrade event.
    let targets10 = make_nodes(10);
    let up_8_2 = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &targets10,
        false,
        Some(ErasureScheme::RS_4_2),
    );
    assert_eq!(up_8_2.resolution.tier2_scheme, Some(ErasureScheme::RS_8_2));
    assert_eq!(up_8_2.events.len(), 1);
    assert_eq!(up_8_2.events[0].event_type, "placement.scheme_upgraded");
}

#[test]
fn auto_policy_handles_single_node_disk_ec_and_fail_closed_downgrade_guard() {
    // Single node with 3 disks (< 4) -> None.
    let one_node_3disks = vec![make_node_target(1, "node-01", &["d0", "d1", "d2"])];
    let d3 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_3disks, true, None);
    assert_eq!(d3.resolution.tier2_scheme, None);
    assert!(!d3.resolution.single_node_disk_ec);

    // Single node with 4 disks (across targets on same node) -> RS(2,1) with single_node_disk_ec.
    let one_node_4disks = vec![
        make_node_target(1, "node-01", &["d0", "d1"]),
        make_node_target(2, "node-01", &["d2", "d3"]),
    ];
    let d4 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_4disks, true, None);
    assert_eq!(d4.resolution.tier1_replicas, 1);
    assert_eq!(d4.resolution.tier2_scheme, Some(ErasureScheme::RS_2_1));
    assert!(d4.resolution.single_node_disk_ec);
    assert_eq!(d4.events.len(), 1);
    assert_eq!(d4.events[0].event_type, "placement.scheme_upgraded");

    // Single node with 6 disks -> RS(4,2) with single_node_disk_ec.
    let one_node_6disks = vec![make_node_target(
        1,
        "node-01",
        &["d0", "d1", "d2", "d3", "d4", "d5"],
    )];
    let d6 = SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_6disks, true, None);
    assert_eq!(d6.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
    assert!(d6.resolution.single_node_disk_ec);

    // Unhealthy & draining nodes are excluded before counting; downgrade below floor blocks fail-closed!
    let mut targets = make_nodes(6);
    targets[4].unhealthy = true;
    targets[5].draining = true; // leaves 4 healthy nodes -> resolves RS(2,1) < floor RS(4,2)!
    let blocked = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &targets,
        false,
        Some(ErasureScheme::RS_4_2),
    );
    assert_eq!(blocked.resolution.tier2_scheme, None);
    assert!(blocked.resolution.upgrade_blocked_reason.is_some());
    assert_eq!(blocked.events.len(), 1);
    assert_eq!(
        blocked.events[0].event_type,
        "placement.scheme_upgrade_blocked"
    );
    assert_eq!(blocked.events[0].severity, EventSeverity::Warning);
    assert!(blocked.events[0].validate().is_ok());
}
