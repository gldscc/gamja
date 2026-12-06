use super::*;
use crate::test_support::{create_store, grp_id, make_target_ex, rep_id};
use contracts::events::EventSeverity;
use placement::{MediaClass, TierRole};
use volume::Limits;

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

#[test]
fn plan_stripe_for_request_matches_with_and_without_cluster_map_across_rs_and_lrc() -> Result<()> {
    use crate::{
        LocalShardStore, ReplState,
        test_support::{create_store, grp_id, pattern_bytes, rep_id, seg_id},
    };
    use placement::ClusterMap;
    use volume::Limits;

    let mut targets: Vec<ReplicaTarget> = (1..=22u8)
        .map(|i| {
            let tier = if i <= 18 {
                TierRole::Hot
            } else {
                TierRole::Cold
            };
            let mut t = make_target_ex(
                i,
                &format!("node-{i:02}"),
                Some(&format!("rack-{}", (i - 1) % 4)),
                &[&format!("nvme-{i:02}")],
                MediaClass::Nvme,
                tier,
            );
            t.zone = Some(format!("zone-{}", (i - 1) % 2));
            t.labels.insert(
                "region".into(),
                if i <= 20 { "us-east" } else { "us-west" }.into(),
            );
            t
        })
        .collect();
    targets[19].draining = true;

    let dir = tempfile::tempdir()?;
    let cluster_map = ClusterMap::build(7, targets.clone(), BTreeMap::new())?;
    let manifests = ReplState::new(create_store(
        dir.path(),
        "plan-parity.img",
        8 << 20,
        Limits::default(),
    )?);
    let stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();

    let mut hot_policy = PlacementPolicy {
        strict_tier: true,
        target_tier: TierRole::Hot,
        ..PlacementPolicy::default()
    };
    hot_policy
        .required_labels
        .insert("region".into(), "us-east".into());
    hot_policy
        .preferred_labels
        .insert("tier".into(), "fast".into());

    let lrc_4_2_1 = ErasureScheme::Lrc {
        data_shards: 4,
        local_parities: 2,
        global_parities: 1,
    };
    let schemes = [
        ErasureScheme::RS_2_1,
        ErasureScheme::RS_4_2,
        ErasureScheme::RS_8_2,
        lrc_4_2_1,
        ErasureScheme::LRC_12_2_2,
    ];
    let policies = [PlacementPolicy::default(), hot_policy];
    let mut exclude_one = BTreeSet::new();
    exclude_one.insert(rep_id(2));
    let excludes = [BTreeSet::new(), exclude_one];

    for scheme in schemes {
        let shard_bytes = scheme.shard_bytes_for(512 * 1024)?;
        for policy in &policies {
            for exclude in &excludes {
                for seg_num in [1u8, 7, 42] {
                    let seg = seg_id(seg_num);
                    let base = || SealRequest {
                        group: grp_id(1),
                        segment: seg,
                        scheme,
                        targets: &targets,
                        exclude_replicas: exclude,
                        stores: &stores,
                        manifests: &manifests,
                    };
                    let with_map = super::pipeline::plan_stripe_for_request(
                        &base().with_cluster_map(Some(&cluster_map)),
                        shard_bytes,
                        policy,
                    )?;
                    let without_map = super::pipeline::plan_stripe_for_request(
                        &base().with_cluster_map(None),
                        shard_bytes,
                        policy,
                    )?;
                    assert_eq!(with_map, without_map);
                }
            }
        }
    }

    // End-to-end SegmentSealer parity for RS and LRC with real LocalShardStores.
    let store = create_store(dir.path(), "sealer-parity.img", 32 << 20, Limits::default())?;
    let mut real_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for t in &targets[..8] {
        real_stores.insert(
            t.replica,
            Arc::new(LocalShardStore::open(
                t.replica,
                dir.path().join(format!("shard-{}", t.node)),
                store.clone(),
            )?),
        );
    }
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let small_targets = targets[..8].to_vec();
    let small_map = ClusterMap::build(1, small_targets.clone(), BTreeMap::new())?;
    for (idx, scheme) in [ErasureScheme::RS_4_2, lrc_4_2_1].into_iter().enumerate() {
        let payload = pattern_bytes(256 * 1024, idx as u64 + 1);
        let seg = seg_id(100 + idx as u8);
        let m_cached_store = ReplState::new(create_store(
            dir.path(),
            &format!("m-cached-{idx}.img"),
            8 << 20,
            Limits::default(),
        )?);
        let m_rebuilt_store = ReplState::new(create_store(
            dir.path(),
            &format!("m-rebuilt-{idx}.img"),
            8 << 20,
            Limits::default(),
        )?);
        let exclude = BTreeSet::new();
        let m_cached = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp_id(9),
                segment: seg,
                scheme,
                targets: &small_targets,
                exclude_replicas: &exclude,
                stores: &real_stores,
                manifests: &m_cached_store,
            }
            .with_cluster_map(Some(&small_map)),
        )?;
        let m_rebuilt = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp_id(9),
                segment: seg,
                scheme,
                targets: &small_targets,
                exclude_replicas: &exclude,
                stores: &real_stores,
                manifests: &m_rebuilt_store,
            }
            .with_cluster_map(None),
        )?;
        assert_eq!(m_cached, m_rebuilt);
    }
    Ok(())
}

#[test]
fn sealer_and_auto_sealer_sweep_stale_scratch_on_startup_and_heal_buffer_cleans_on_drop()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "scratch-sweep.img", 16 << 20, Limits::default())?;
    let scratch_root = dir.path().join("scratch");
    let stale_seal = scratch_root.join(".seal-tmp").join("orphan-seg-dir");
    let stale_auto = scratch_root.join(".auto-seal-tmp").join("orphan-auto-dir");
    std::fs::create_dir_all(&stale_seal)?;
    std::fs::create_dir_all(&stale_auto)?;
    model::fs::atomic_write(&stale_seal.join("parity-00.tmp"), b"orphan-parity", None)?;
    model::fs::atomic_write(&stale_auto.join("source.seg"), b"orphan-spool", None)?;

    let sealer = Arc::new(SegmentSealer::new(store.clone(), scratch_root.clone())?);
    assert!(
        !stale_seal.exists(),
        ".seal-tmp orphan must be swept on init"
    );

    let _auto = crate::AutoSealer::with_system_clock(
        store.clone(),
        sealer,
        scratch_root,
        crate::AutoSealerConfig::new(grp_id(1), rep_id(1), ErasureScheme::RS_2_1),
    )?;
    assert!(
        !stale_auto.exists(),
        ".auto-seal-tmp orphan must be swept on init"
    );

    // Dropping `HealBuffer` directly before `into_reader` must unlink its temp file.
    let mut heal_buf = crate::healer::probe::HealBuffer::new(&store, 4 * 1024 * 1024)?;
    std::io::Write::write_all(&mut heal_buf, b"partial-heal")?;
    let temp_path = heal_buf.temp_path_for_test().map(PathBuf::from);
    assert!(temp_path.as_ref().is_some_and(|p| p.exists()));
    drop(heal_buf);
    assert!(temp_path.as_ref().is_some_and(|p| !p.exists()));
    Ok(())
}
