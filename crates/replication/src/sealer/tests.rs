use super::*;
use crate::test_support::make_target_ex;
use contracts::events::EventSeverity;
use placement::{MediaClass, TierRole};

fn make_node_target(id: u8, node: &str, devices: &[&str]) -> ReplicaTarget {
    make_target_ex(
        id,
        node,
        Some(&format!("rack-{}", id % 3)),
        devices,
        MediaClass::Nvme,
        TierRole::Hot,
    )
}

fn make_nodes(count: usize) -> Vec<ReplicaTarget> {
    (1..=count)
        .map(|i| make_node_target(i as u8, &format!("node-{i:02}"), &[&format!("nvme-{i:02}")]))
        .collect()
}

#[test]
fn auto_policy_scales_tier1_and_tier2_across_cluster_sizes() {
    for nodes in [1usize, 2] {
        let decision =
            SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &make_nodes(nodes), false, None)
                .unwrap();
        assert_eq!(
            (
                decision.resolution.tier1_replicas,
                decision.resolution.tier2_scheme,
                decision.resolution.single_node_disk_ec
            ),
            (nodes, None, false)
        );
        assert!(decision.resolution.upgrade_blocked_reason.is_none() && decision.events.is_empty());
    }

    for (nodes, expected) in [
        (3usize, ErasureScheme::RS_2_1),
        (5, ErasureScheme::RS_2_1),
        (6, ErasureScheme::RS_4_2),
        (9, ErasureScheme::RS_4_2),
        (10, ErasureScheme::RS_8_2),
        (15, ErasureScheme::RS_8_2),
        (16, ErasureScheme::LRC_12_2_2),
        (20, ErasureScheme::LRC_12_2_2),
    ] {
        let decision =
            SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &make_nodes(nodes), false, None)
                .unwrap();
        assert_eq!(
            (
                decision.resolution.tier1_replicas,
                decision.resolution.tier2_scheme
            ),
            (3, Some(expected))
        );
        assert!(decision.resolution.upgrade_blocked_reason.is_none() && decision.events.len() == 1);
        assert_eq!(
            (
                decision.events[0].event_type.as_str(),
                decision.events[0].severity
            ),
            ("placement.scheme_upgraded", EventSeverity::Info)
        );
        assert!(decision.events[0].validate().is_ok());
    }

    let steady = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &make_nodes(6),
        false,
        Some(ErasureScheme::RS_4_2),
    )
    .unwrap();
    assert_eq!(steady.resolution.tier2_scheme, Some(ErasureScheme::RS_4_2));
    assert!(steady.events.is_empty());

    let up_8_2 = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &make_nodes(10),
        false,
        Some(ErasureScheme::RS_4_2),
    )
    .unwrap();
    assert_eq!(up_8_2.resolution.tier2_scheme, Some(ErasureScheme::RS_8_2));
    assert_eq!(up_8_2.events.len(), 1);
    assert_eq!(up_8_2.events[0].event_type, "placement.scheme_upgraded");
    assert_eq!(
        up_8_2.events[0].data["healthy_nodes"],
        serde_json::json!(10)
    );
    assert_eq!(
        up_8_2.events[0].data["single_node_backing_devices"],
        serde_json::json!(0)
    );
    assert_eq!(
        up_8_2.events[0].data["single_node_disk_ec"],
        serde_json::json!(false)
    );
    assert_eq!(
        up_8_2.events[0].data["previous_floor"],
        serde_json::to_value(ErasureScheme::RS_4_2).unwrap()
    );
    assert_eq!(
        up_8_2.events[0].data["new_scheme"],
        serde_json::to_value(ErasureScheme::RS_8_2).unwrap()
    );
    assert_eq!(
        up_8_2.events[0].data["tier1_replicas"],
        serde_json::json!(3)
    );
    assert!(up_8_2.events[0].data.get("next_upgrade_hint").is_some());
}

#[test]
fn auto_policy_handles_single_node_disk_ec_and_fail_closed_downgrade_guard() {
    let d3 = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &[make_node_target(1, "node-01", &["d0", "d1", "d2"])],
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        (
            d3.resolution.tier2_scheme,
            d3.resolution.single_node_disk_ec
        ),
        (None, false)
    );

    let one_node_4disks = [
        make_node_target(1, "node-01", &["d0", "d1"]),
        make_node_target(2, "node-01", &["d2", "d3"]),
    ];
    let d4 =
        SegmentSealer::resolve_scheme(ErasurePolicy::Auto, &one_node_4disks, true, None).unwrap();
    assert_eq!(
        (
            d4.resolution.tier1_replicas,
            d4.resolution.tier2_scheme,
            d4.resolution.single_node_disk_ec
        ),
        (1, Some(ErasureScheme::RS_2_1), true)
    );
    assert_eq!(d4.events[0].event_type, "placement.scheme_upgraded");

    let d6 = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &[make_node_target(
            1,
            "node-01",
            &["d0", "d1", "d2", "d3", "d4", "d5"],
        )],
        true,
        None,
    )
    .unwrap();
    assert_eq!(
        (
            d6.resolution.tier2_scheme,
            d6.resolution.single_node_disk_ec
        ),
        (Some(ErasureScheme::RS_4_2), true)
    );

    let mut targets = make_nodes(6);
    targets[4].unhealthy = true;
    targets[5].draining = true;
    let blocked = SegmentSealer::resolve_scheme(
        ErasurePolicy::Auto,
        &targets,
        false,
        Some(ErasureScheme::RS_4_2),
    )
    .unwrap();
    assert!(
        blocked.resolution.tier2_scheme.is_none()
            && blocked.resolution.upgrade_blocked_reason.is_some()
    );
    assert_eq!(
        (
            blocked.events.len(),
            blocked.events[0].event_type.as_str(),
            blocked.events[0].severity
        ),
        (
            1,
            "placement.scheme_upgrade_blocked",
            EventSeverity::Warning
        )
    );
    assert!(blocked.events[0].validate().is_ok());
    assert_eq!(
        blocked.events[0].data["healthy_nodes"],
        serde_json::json!(4)
    );
    assert_eq!(
        blocked.events[0].data["single_node_backing_devices"],
        serde_json::json!(0)
    );
    assert_eq!(
        blocked.events[0].data["single_node_disk_ec"],
        serde_json::json!(false)
    );
    assert_eq!(
        blocked.events[0].data["current_tier2_floor"],
        serde_json::to_value(ErasureScheme::RS_4_2).unwrap()
    );
    assert!(blocked.events[0].data["reason"].is_string());
    assert!(blocked.events[0].data.get("next_upgrade_hint").is_some());
}
