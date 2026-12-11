use super::*;
use crate::hierarchy::ClusterMap;
use crate::replication::{ReplicaTarget, plan_quorum_group_with_policy};
use contracts::replication::{ReplicaGroupId, ReplicaId};
use model::ChunkId;
use std::collections::BTreeSet;
use std::time::Instant;

fn id16(id: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[12..16].copy_from_slice(&(id + 1).to_be_bytes());
    b
}
fn rep(id: u32) -> ReplicaId {
    ReplicaId(id16(id))
}
fn grp(id: u32) -> ReplicaGroupId {
    ReplicaGroupId(id16(id))
}
fn mk_target(id: u32, node: String, zone: &str, rack: &str, dev: String) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep(id),
        pool: format!("{:032x}", u128::from(id) + 1),
        node,
        zone: Some(zone.into()),
        rack: Some(rack.into()),
        backing_devices: vec![dev],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::Nvme,
        tier_role: TierRole::Hot,
        labels: BTreeMap::new(),
        primary_affinity: 100,
        draining: false,
        unhealthy: false,
    }
}

fn make_cluster(zones: usize, racks: usize, nodes: usize) -> Vec<ReplicaTarget> {
    let mut out = Vec::with_capacity(zones * racks * nodes);
    let mut id = 0u32;
    for z in 0..zones {
        for r in 0..racks {
            for n in 0..nodes {
                out.push(mk_target(
                    id,
                    format!("node-z{z}-r{r}-n{n}"),
                    &format!("zone-{z}"),
                    &format!("rack-z{z}-{r}"),
                    format!("nvme-{id}"),
                ));
                id += 1;
            }
        }
    }
    out
}

fn bench_select(map: &ClusterMap, count: usize, iters: usize) -> f64 {
    let (policy, excl) = (PlacementPolicy::default(), BTreeSet::new());
    let keys: Vec<_> = (0..iters as u32)
        .map(|i| ChunkId::from_bytes(&i.to_le_bytes()))
        .collect();
    let mut out = Vec::with_capacity(count);
    for key in keys.iter().take(64) {
        map.select_target_indices_into(*key, count, 1 << 20, &policy, &excl, &mut out)
            .unwrap();
        std::hint::black_box(&out);
    }
    let start = Instant::now();
    for key in &keys {
        map.select_target_indices_into(*key, count, 1 << 20, &policy, &excl, &mut out)
            .unwrap();
        std::hint::black_box(&out);
    }
    start.elapsed().as_nanos() as f64 / iters as f64
}

#[test]
fn ten_thousand_node_lookup_latency_and_log_n_scaling() -> Result<()> {
    let map_100 = ClusterMap::build(1, make_cluster(10, 2, 5), BTreeMap::new())?;
    let map_1000 = ClusterMap::build(1, make_cluster(10, 10, 10), BTreeMap::new())?;
    let map_10000 = ClusterMap::build(1, make_cluster(10, 20, 50), BTreeMap::new())?;
    assert_eq!(map_10000.targets().len(), 10_000);

    let ns_10000_r1 = bench_select(&map_10000, 1, 2_000);
    let ns_100 = bench_select(&map_100, 3, 2_000);
    let _ns_1000 = bench_select(&map_1000, 3, 2_000);
    let ns_10000 = bench_select(&map_10000, 3, 2_000);

    let policy = PlacementPolicy::default();
    for i in 0..1_000u32 {
        let plan = map_10000.plan_quorum(grp(i), 3, 1 << 20, &policy)?;
        let zones: BTreeSet<_> = plan.members.iter().map(|m| m.zone.as_deref()).collect();
        let racks: BTreeSet<_> = plan.members.iter().map(|m| m.rack.as_deref()).collect();
        assert_eq!((plan.members.len(), zones.len(), racks.len()), (3, 3, 3));
    }
    assert!(ns_10000 <= ns_100 * 4.0 + 200.0);
    if !cfg!(debug_assertions) {
        assert!(ns_10000_r1 < 500.0 && ns_10000 < 500.0);
    }
    Ok(())
}

#[test]
fn minimal_churn_near_one_over_n_on_node_add_and_remove() -> Result<()> {
    let (policy, excl, groups) = (PlacementPolicy::default(), BTreeSet::new(), 2_000usize);
    for (zones, racks, nodes) in [(10usize, 2usize, 5usize), (10, 20, 5)] {
        let base_n = zones * racks * nodes;
        let base = make_cluster(zones, racks, nodes);
        let mut added = base.clone();
        added.push(mk_target(
            base_n as u32,
            format!("node-z0-r0-n{nodes}"),
            "zone-0",
            "rack-z0-0",
            format!("nvme-{base_n}"),
        ));
        let mut removed = base.clone();
        removed.pop();

        let mb = ClusterMap::build(1, base, BTreeMap::new())?;
        let ma = ClusterMap::build(2, added, BTreeMap::new())?;
        let mr = ClusterMap::build(3, removed, BTreeMap::new())?;
        let (mut m_add, mut m_rem, mut m_r3) = (0usize, 0usize, 0usize);
        for g in 0..groups as u32 {
            let k = ChunkId::from_bytes(&g.to_le_bytes());
            let b1 = mb.select_target_indices(k, 1, 1024, &policy, &excl)?;
            let a1 = ma.select_target_indices(k, 1, 1024, &policy, &excl)?;
            let r1 = mr.select_target_indices(k, 1, 1024, &policy, &excl)?;
            m_add += usize::from(mb.targets()[b1[0]].replica != ma.targets()[a1[0]].replica);
            m_rem += usize::from(mb.targets()[b1[0]].replica != mr.targets()[r1[0]].replica);
            let b3 = mb.select_target_indices(k, 3, 1024, &policy, &excl)?;
            let a3 = ma.select_target_indices(k, 3, 1024, &policy, &excl)?;
            m_r3 += (0..3)
                .filter(|&s| mb.targets()[b3[s]].replica != ma.targets()[a3[s]].replica)
                .count();
        }
        let bound = 3.0 / base_n as f64;
        assert!((m_add as f64 / groups as f64) < bound);
        assert!((m_rem as f64 / groups as f64) < bound);
        assert!((m_r3 as f64 / (groups * 3) as f64) < bound);
    }
    Ok(())
}

#[test]
fn tier_labels_affinity_and_overrides_enforced() -> Result<()> {
    let mk = |id, media, role, aff, labels: &[(&str, &str)]| {
        let mut t = mk_target(
            id,
            format!("n{id}"),
            &format!("z{id}"),
            &format!("r{id}"),
            format!("d{id}"),
        );
        t.media_class = media;
        t.tier_role = role;
        t.primary_affinity = aff;
        t.labels = labels.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        t
    };
    let targets = vec![
        mk(
            0,
            MediaClass::Nvme,
            TierRole::Hot,
            0,
            &[("tier", "fast"), ("az", "a")],
        ),
        mk(
            1,
            MediaClass::Ssd,
            TierRole::Hybrid,
            80,
            &[("tier", "fast"), ("az", "b")],
        ),
        mk(2, MediaClass::Hdd, TierRole::Cold, 100, &[("az", "c")]),
    ];
    let reps = |p: &crate::replication::QuorumPlan| {
        p.members.iter().map(|m| m.replica).collect::<Vec<_>>()
    };

    let hot = plan_quorum_group_with_policy(
        grp(1),
        3,
        1024,
        &targets,
        &PlacementPolicy {
            target_tier: TierRole::Hot,
            strict_tier: false,
            ..Default::default()
        },
    )?;
    assert_eq!(
        (reps(&hot), hot.primary),
        (vec![rep(0), rep(1), rep(2)], rep(2))
    );

    let cold = plan_quorum_group_with_policy(
        grp(1),
        3,
        1024,
        &targets,
        &PlacementPolicy {
            target_tier: TierRole::Cold,
            strict_tier: false,
            ..Default::default()
        },
    )?;
    assert_eq!(reps(&cold), vec![rep(2), rep(1), rep(0)]);

    let strict = PlacementPolicy {
        target_tier: TierRole::Hot,
        strict_tier: true,
        ..Default::default()
    };
    assert!(matches!(
        plan_quorum_group_with_policy(grp(1), 3, 1024, &targets, &strict),
        Err(Error::ResourceExhausted(_))
    ));

    let fast = BTreeMap::from([("tier".into(), "fast".into())]);
    let req = PlacementPolicy {
        required_labels: fast.clone(),
        ..Default::default()
    };
    let p_req = plan_quorum_group_with_policy(grp(2), 2, 1024, &targets, &req)?;
    assert!(
        p_req
            .members
            .iter()
            .all(|m| m.labels.get("tier").map(String::as_str) == Some("fast"))
    );
    assert!(matches!(
        plan_quorum_group_with_policy(grp(2), 3, 1024, &targets, &req),
        Err(Error::ResourceExhausted(_))
    ));

    let pref = PlacementPolicy {
        preferred_labels: fast,
        ..Default::default()
    };
    let p_pref = plan_quorum_group_with_policy(grp(3), 2, 1024, &targets, &pref)?;
    assert!(
        p_pref
            .members
            .iter()
            .all(|m| m.labels.get("tier").map(String::as_str) == Some("fast"))
    );

    let map = ClusterMap::build(
        7,
        targets,
        BTreeMap::from([(grp(9), vec![rep(2), rep(1), rep(0)])]),
    )?;
    let ov = map.plan_quorum(grp(9), 3, 1024, &PlacementPolicy::default())?;
    assert_eq!(
        (reps(&ov), ov.primary),
        (vec![rep(2), rep(1), rep(0)], rep(2))
    );

    // Media preference within same tier, shared backing_devices exclusion, all-zero affinity fallback.
    let mk_m = |id, media, role, dev: &str| {
        let mut t = mk(id, media, role, 0, &[]);
        t.backing_devices = vec![dev.into()];
        t
    };
    let media_targets = vec![
        mk_m(10, MediaClass::Nvme, TierRole::Hot, "dev-nvme"),
        mk_m(11, MediaClass::Ssd, TierRole::Hot, "dev-ssd"),
        mk_m(12, MediaClass::Hdd, TierRole::Hot, "dev-shared"),
        mk_m(13, MediaClass::Hdd, TierRole::Cold, "dev-shared"),
    ];
    let h1 = plan_quorum_group_with_policy(
        grp(10),
        2,
        1024,
        &media_targets,
        &PlacementPolicy {
            target_tier: TierRole::Hot,
            ..Default::default()
        },
    )?;
    assert_eq!(
        (
            h1.members[0].media_class,
            h1.members[1].media_class,
            h1.primary
        ),
        (MediaClass::Nvme, MediaClass::Ssd, h1.members[0].replica)
    );

    let c2 = plan_quorum_group_with_policy(
        grp(11),
        3,
        1024,
        &media_targets,
        &PlacementPolicy {
            target_tier: TierRole::Cold,
            ..Default::default()
        },
    )?;
    assert_eq!(reps(&c2), vec![rep(13), rep(11), rep(10)]);
    Ok(())
}

#[test]
fn typed_zone_failure_domain_media_and_capacity_agree_across_paths() -> Result<()> {
    use crate::hierarchy::PrimarySeededRequest;
    use contracts::slab::{ShardLoc, SlabId, SlabLoc};

    // 8 nodes: 4 in zone-a (2 racks, mixed NVMe/HDD + Hot/Cold), 4 in zone-b (NVMe/Hot).
    // Deliberately leave `labels` empty so `required_zone` must match typed `target.zone`.
    let mut targets = Vec::new();
    for i in 0..8u32 {
        let in_a = i < 4;
        let zone = if in_a { "zone-a" } else { "zone-b" };
        let rack = format!("rack-{zone}-{}", i % 2);
        let mut t = mk_target(i, format!("node-{i}"), zone, &rack, format!("dev-{i}"));
        if in_a && i == 3 {
            t.media_class = MediaClass::Hdd;
            t.tier_role = TierRole::Cold;
        }
        targets.push(t);
    }

    let map = ClusterMap::build(1, targets.clone(), BTreeMap::new())?;
    let policy = PlacementPolicy {
        required_zone: Some("zone-a".into()),
        failure_domain: Some(FailureDomain::Rack),
        preferred_media_class: Some(MediaClass::Nvme),
        target_tier: TierRole::Hot,
        strict_tier: true,
        ..PlacementPolicy::default()
    };

    // Only nodes 0, 1, 2 are zone-a + Hot (node 3 is Cold; nodes 4..7 are zone-b).
    let counts = map.eligible_node_counts(4096, &policy)?;
    assert_eq!(
        (
            counts.total_nodes,
            counts.healthy_nodes,
            counts.policy_eligible_nodes,
            counts.eligible_nodes
        ),
        (8, 8, 3, 3)
    );

    let seeded = map.select_primary_seeded_indices(PrimarySeededRequest {
        key: ChunkId::from_bytes(b"seeded-zone-a"),
        count: 3,
        required_bytes: 4096,
        policy: &policy,
        primary_hint: Some(targets[0].replica),
        primary_stripe_seed: 1,
    })?;
    assert_eq!(seeded.len(), 3);
    for &idx in &seeded {
        assert_eq!(map.targets()[idx].zone.as_deref(), Some("zone-a"));
        assert_eq!(map.targets()[idx].tier_role, TierRole::Hot);
    }

    // Asking for 4 members fails closed even though zone-b has 4 healthy Hot nodes.
    assert!(matches!(
        map.select_primary_seeded_indices(PrimarySeededRequest {
            key: ChunkId::from_bytes(b"seeded-zone-a-4"),
            count: 4,
            required_bytes: 4096,
            policy: &policy,
            primary_hint: Some(targets[0].replica),
            primary_stripe_seed: 1,
        }),
        Err(Error::ResourceExhausted(_))
    ));

    // Replacement with relaxed tier picks the 4th zone-a node (index 3), never zone-b.
    let relaxed = PlacementPolicy {
        strict_tier: false,
        ..policy.clone()
    };
    let slab_loc = SlabLoc {
        slab_id: SlabId(7),
        primary_node: targets[0].node.clone(),
        primary_replica: targets[0].replica.0,
        shards: seeded
            .iter()
            .enumerate()
            .map(|(i, &idx)| ShardLoc {
                index: i as u8,
                replica: targets[idx].replica.0,
                node: targets[idx].node.clone(),
            })
            .collect(),
    };
    let exclude = BTreeSet::from([ReplicaId(slab_loc.shards[2].replica)]);
    let replaced = map.plan_replacement(&slab_loc, 4096, 2, &[2], &relaxed, &exclude)?;
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].target.replica, targets[3].replica);
    assert_eq!(replaced[0].target.zone.as_deref(), Some("zone-a"));

    // Strict-tier replacement fails closed (node 3 is Cold, zone-b is out of zone).
    assert!(matches!(
        map.plan_replacement(&slab_loc, 4096, 2, &[2], &policy, &exclude),
        Err(Error::ResourceExhausted(_))
    ));

    // Insufficient eligible capacity fails closed across initial, seeded, and replacement.
    let mut full_targets = targets.clone();
    for t in &mut full_targets {
        if t.zone.as_deref() == Some("zone-a") {
            t.unavailable_bytes = t.capacity_bytes - 1024;
        }
    }
    let full_map = ClusterMap::build(2, full_targets, BTreeMap::new())?;
    let full_counts = full_map.eligible_node_counts(4096, &relaxed)?;
    assert_eq!(full_counts.policy_eligible_nodes, 4);
    assert_eq!(full_counts.eligible_nodes, 0);
    assert!(matches!(
        full_map.select_target_indices(
            ChunkId::from_bytes(b"cap-check"),
            3,
            4096,
            &relaxed,
            &BTreeSet::new(),
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        full_map.select_primary_seeded_indices(PrimarySeededRequest {
            key: ChunkId::from_bytes(b"cap-check"),
            count: 3,
            required_bytes: 4096,
            policy: &relaxed,
            primary_hint: Some(targets[0].replica),
            primary_stripe_seed: 1,
        }),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        full_map.plan_replacement(&slab_loc, 4096, 3, &[2], &relaxed, &exclude),
        Err(Error::ResourceExhausted(_))
    ));

    // FailureDomain::Zone spreads across zones when required_zone is unset.
    let zone_spread = PlacementPolicy {
        failure_domain: Some(FailureDomain::Zone),
        ..PlacementPolicy::default()
    };
    let spread = map.select_primary_seeded_indices(PrimarySeededRequest {
        key: ChunkId::from_bytes(b"zone-spread"),
        count: 2,
        required_bytes: 4096,
        policy: &zone_spread,
        primary_hint: Some(targets[0].replica),
        primary_stripe_seed: 1,
    })?;
    let zones: BTreeSet<_> = spread
        .iter()
        .map(|&idx| map.targets()[idx].zone.as_deref())
        .collect();
    assert_eq!(zones.len(), 2);
    Ok(())
}
