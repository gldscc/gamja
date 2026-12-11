//! Cross-path placement invariant tests for issue #1075:
//! normal initial placement, degraded write-remap, and replacement/healing
//! must enforce identical required-attribute, tier, capacity, and failure-domain
//! invariants via `crates/placement`, including across topology updates and
//! restart/failover (`K >= 4`) with zero residual staged shard data.

use super::{
    BlockTransport, ErasureProfile, SLAB_STRIPE_ALIGN_BYTES, ShardTransport, SlabConfig,
    SlabDescribePayload, SlabFabric, plan_placement_with_policy,
};
use crate::placement_policy::placement_policy_from_record;
use contracts::{
    controller::PlacementPolicyRecord,
    replication::{ErasurePolicy, ErasureScheme, ReplicaId},
    slab::{SlabId, SlabPort},
};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::{MediaClass, PlacementPolicy, TierRole, replication::ReplicaTarget};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::TempDir;
use volume::block_container::{BlockContainer, BlockContainerFormat, RingLane};

fn make_target(id: u8, zone: &str, rack: &str, media: MediaClass, role: TierRole) -> ReplicaTarget {
    let mut rep = [0u8; 16];
    rep[15] = id;
    ReplicaTarget {
        replica: ReplicaId(rep),
        pool: format!("{:032x}", u128::from(id)),
        node: format!("node-{id:02}"),
        zone: Some(zone.into()),
        rack: Some(rack.into()),
        backing_devices: vec![format!("disk-{id:02}")],
        capacity_bytes: 16 << 20,
        unavailable_bytes: 0,
        weight: 1,
        media_class: media,
        tier_role: role,
        labels: Default::default(),
        primary_affinity: 100 - id,
        draining: false,
        unhealthy: false,
    }
}

fn structured_data(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            (x >> 56) as u8
        })
        .collect()
}

struct DiskCluster {
    transport: Arc<BlockTransport>,
    paths: Vec<(ReplicaId, PathBuf)>,
    primary_ring: Arc<volume::block_container::RingWal>,
}

fn open_disk_cluster(dir: &Path, targets: &[ReplicaTarget]) -> Result<DiskCluster> {
    let transport = Arc::new(BlockTransport::new());
    let mut paths = Vec::with_capacity(targets.len());
    let mut primary_ring = None;
    for (idx, target) in targets.iter().enumerate() {
        let img = dir.join(format!("{}.img", target.node));
        let container = BlockContainer::format_file(
            &img,
            16 << 20,
            BlockContainerFormat {
                pool_id: target.replica.0,
                replica_id: target.replica.0,
                disk_id: target.node.clone(),
                slab_slot_bytes: None,
            },
        )?;
        if idx == 0 {
            primary_ring = Some(Arc::clone(container.ring_wal(RingLane::MetaWal)));
        }
        transport.register_disk(
            target.replica,
            Arc::clone(container.slab_region()),
            target.node.clone(),
        );
        paths.push((target.replica, img));
    }
    Ok(DiskCluster {
        transport,
        paths,
        primary_ring: primary_ring.expect("at least one target"),
    })
}

fn reopen_disk_cluster(
    paths: &[(ReplicaId, PathBuf)],
    primary_idx: usize,
) -> Result<(Arc<BlockTransport>, Arc<volume::block_container::RingWal>)> {
    let transport = Arc::new(BlockTransport::new());
    let mut primary_ring = None;
    for (idx, (rep, img)) in paths.iter().enumerate() {
        let container = BlockContainer::open(img)?;
        if idx == primary_idx {
            primary_ring = Some(Arc::clone(container.ring_wal(RingLane::MetaWal)));
        }
        transport.register_disk(
            *rep,
            Arc::clone(container.slab_region()),
            format!("reopened-{idx}"),
        );
    }
    Ok((transport, primary_ring.expect("valid primary_idx")))
}

/// Transport wrapper that injects transient write failure on specified replicas.
struct FaultyWriteTransport {
    inner: Arc<BlockTransport>,
    fail_writes: Mutex<BTreeSet<ReplicaId>>,
}

impl ShardTransport for FaultyWriteTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if self.fail_writes.lock().contains(&replica) {
            return Err(Error::Io(std::io::Error::other(
                "injected shard write failure",
            )));
        }
        self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.inner
            .read_range(replica, slab_id, shard_index, offset, len)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.inner
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.inner.describe_slab(replica, slab_id)
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        !self.fail_writes.lock().contains(&replica) && self.inner.is_healthy(replica)
    }
}

#[test]
fn cross_path_policy_invariants_across_normal_degraded_and_replacement() -> Result<()> {
    let dir = TempDir::new()?;
    // 8 nodes: 4 in zone-a (nodes 1..=4, 2 racks), 4 in zone-b (nodes 5..=8, 2 racks).
    let targets: Vec<ReplicaTarget> = (1..=8u8)
        .map(|i| {
            let zone = if i <= 4 { "zone-a" } else { "zone-b" };
            let rack = format!("rack-{zone}-{}", i % 2);
            make_target(i, zone, &rack, MediaClass::Nvme, TierRole::Hot)
        })
        .collect();
    let cluster = open_disk_cluster(dir.path(), &targets)?;
    let faulty = Arc::new(FaultyWriteTransport {
        inner: Arc::clone(&cluster.transport),
        fail_writes: Mutex::new(BTreeSet::new()),
    });

    let policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "zone-a-rs21".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        failure_domain: Some("rack".into()),
        required_zone: Some("zone-a".into()),
        preferred_media_class: Some("nvme".into()),
        ..PlacementPolicyRecord::default()
    })?;
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.placement_policy.store(Arc::new(policy.clone()));

    let fabric = SlabFabric::new(cfg, Arc::clone(&faulty) as Arc<dyn ShardTransport>)?;

    // 1. Normal initial placement stays strictly in zone-a with RS(2,1).
    let d1 = structured_data(11, 96 * 1024);
    let p1 = fabric.put(&d1)?;
    fabric.seal_active_slab()?;
    let stripes1 = fabric.directory().slab_stripes(p1.slab_id);
    assert_eq!(stripes1.len(), 1);
    assert_eq!(stripes1[0].header.profile, ErasureProfile::RS_2_1);
    for shard in &stripes1[0].location.shards {
        let t = targets
            .iter()
            .find(|t| t.replica.0 == shard.replica)
            .unwrap();
        assert_eq!(t.zone.as_deref(), Some("zone-a"));
    }

    // 2. Degraded write-remap: fail one zone-a shard target mid-write.
    // Must remap to the remaining 3 zone-a targets (never zone-b!) and keep RS(2,1).
    let doomed_rep = ReplicaId(stripes1[0].location.shards[2].replica);
    faulty.fail_writes.lock().insert(doomed_rep);
    let d2 = structured_data(22, 96 * 1024);
    let p2 = fabric.put(&d2)?;
    fabric.seal_active_slab()?;
    let stripes2 = fabric.directory().slab_stripes(p2.slab_id);
    assert_eq!(stripes2.len(), 1);
    assert_eq!(stripes2[0].header.profile, ErasureProfile::RS_2_1);
    for shard in &stripes2[0].location.shards {
        let rep = ReplicaId(shard.replica);
        assert_ne!(rep, doomed_rep);
        let t = targets.iter().find(|t| t.replica == rep).unwrap();
        assert_eq!(t.zone.as_deref(), Some("zone-a"));
    }
    // Failed pre-remap attempt must leave zero residual staged shards on disk.
    let committed_slabs = BTreeSet::from([p1.slab_id, p2.slab_id]);
    for shard in cluster.transport.list_local_shards()? {
        assert!(
            committed_slabs.contains(&shard.slab_id),
            "unexpected residual staged shard {:?} after degraded remap",
            shard.slab_id
        );
    }

    // 3. Replacement planning on topology_snapshot: with 4 zone-a nodes (1 unhealthy),
    // replacing a missing shard from stripes1 (which used doomed_rep) picks the 4th zone-a spare.
    let snap = fabric.topology_snapshot()?;
    let exclude = BTreeSet::from([doomed_rep]);
    let planned = snap.plan_replacement(
        &stripes1[0].location,
        SLAB_STRIPE_ALIGN_BYTES as u64,
        2,
        &[2],
        &policy,
        &exclude,
    )?;
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0].target.zone.as_deref(), Some("zone-a"));
    assert_ne!(planned[0].target.replica, doomed_rep);

    // 4. Fail a 2nd zone-a node: only 2 healthy nodes remain in zone-a for RS(2,1).
    // Even though 4 healthy nodes exist in zone-b, degraded write-remap MUST fail closed
    // and leave zero residual staged shards without disturbing live extents.
    let second_doomed = ReplicaId(stripes2[0].location.shards[1].replica);
    faulty.fail_writes.lock().insert(second_doomed);
    let shards_before = cluster.transport.list_local_shards()?;
    let d3 = structured_data(33, 96 * 1024);
    let err = fabric.put(&d3).unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)));
    let shards_after = cluster.transport.list_local_shards()?;
    assert_eq!(
        shards_after, shards_before,
        "failed degraded remap must leave zero residual staged shards"
    );
    // Clear transient write faults and verify every previously committed extent is still intact.
    faulty.fail_writes.lock().clear();
    assert_eq!(fabric.get(&p1)?.as_ref(), d1.as_slice());
    assert_eq!(fabric.get(&p2)?.as_ref(), d2.as_slice());
    Ok(())
}

#[test]
fn capacity_only_shortage_above_quorum_never_downgrades_auto_profile_normal_or_degraded()
-> Result<()> {
    let policy = PlacementPolicy {
        required_zone: Some("zone-a".into()),
        ..PlacementPolicy::default()
    };

    // 1. Normal planning, K = 6 healthy zone-a nodes (auto profile RS(4,2), 6 shards):
    // exhausting capacity on 1 node leaves 5 capacity-eligible nodes (> fault_tolerance = 1),
    // which MUST fail closed rather than silently downgrading to RS(2,1).
    let mut targets6: Vec<ReplicaTarget> = (1..=6u8)
        .map(|i| {
            make_target(
                i,
                "zone-a",
                &format!("rack-{i}"),
                MediaClass::Nvme,
                TierRole::Hot,
            )
        })
        .collect();
    let full_plan = plan_placement_with_policy(
        SlabId(1),
        &targets6,
        None,
        Some(targets6[0].replica),
        1,
        &policy,
    )?;
    assert_eq!(full_plan.profile, ErasureProfile::RS_4_2);

    targets6[5].unavailable_bytes =
        targets6[5].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    assert!(matches!(
        plan_placement_with_policy(
            SlabId(2),
            &targets6,
            None,
            Some(targets6[0].replica),
            1,
            &policy
        ),
        Err(Error::ResourceExhausted(_))
    ));
    let dir6 = TempDir::new()?;
    let cluster6 = open_disk_cluster(dir6.path(), &targets6)?;
    let mut cfg6 = SlabConfig::new(targets6.clone());
    cfg6.primary_hint = Some(targets6[0].replica);
    cfg6.fault_tolerance = 1;
    cfg6.cache_budget_bytes = 0;
    cfg6.placement_policy.store(Arc::new(policy.clone()));
    let fabric6 = SlabFabric::new(
        cfg6,
        Arc::clone(&cluster6.transport) as Arc<dyn ShardTransport>,
    )?;
    assert!(matches!(
        fabric6.put(&structured_data(55, 64 * 1024)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(cluster6.transport.list_local_shards()?.is_empty());

    // Contrast: an actual health transition (5 healthy policy-matching nodes) adapts to RS(2,1).
    targets6[5].unhealthy = true;
    let degraded_health_plan = plan_placement_with_policy(
        SlabId(3),
        &targets6,
        None,
        Some(targets6[0].replica),
        1,
        &policy,
    )?;
    assert_eq!(degraded_health_plan.profile, ErasureProfile::RS_2_1);

    // 2. Normal planning, K = 4 healthy zone-a nodes (auto profile RS(2,1), 3 shards):
    // exhausting capacity on 2 nodes leaves 2 capacity-eligible nodes (> fault_tolerance = 1),
    // which MUST fail closed rather than silently downgrading to RS(1,1).
    let mut targets4: Vec<ReplicaTarget> = (1..=4u8)
        .map(|i| {
            make_target(
                i,
                "zone-a",
                &format!("rack-{i}"),
                MediaClass::Nvme,
                TierRole::Hot,
            )
        })
        .collect();
    targets4[2].unavailable_bytes =
        targets4[2].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    targets4[3].unavailable_bytes =
        targets4[3].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    assert!(matches!(
        plan_placement_with_policy(
            SlabId(4),
            &targets4,
            None,
            Some(targets4[0].replica),
            1,
            &policy
        ),
        Err(Error::ResourceExhausted(_))
    ));

    // 3. Degraded planning, K = 7 healthy zone-a nodes: 1 failed node leaves 6 healthy
    // policy-matching nodes (auto profile RS(4,2)); if 1 of those 6 lacks capacity (5 left),
    // degraded planning MUST fail closed rather than downgrading to RS(2,1).
    let mut targets7: Vec<ReplicaTarget> = (1..=7u8)
        .map(|i| {
            make_target(
                i,
                "zone-a",
                &format!("rack-{i}"),
                MediaClass::Nvme,
                TierRole::Hot,
            )
        })
        .collect();
    targets7[5].unavailable_bytes =
        targets7[5].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    let dir7 = TempDir::new()?;
    let cluster7 = open_disk_cluster(dir7.path(), &targets7)?;
    let mut cfg7 = SlabConfig::new(targets7.clone());
    cfg7.primary_hint = Some(targets7[0].replica);
    cfg7.fault_tolerance = 1;
    cfg7.cache_budget_bytes = 0;
    cfg7.placement_policy.store(Arc::new(policy.clone()));
    let fabric7 = SlabFabric::new(
        cfg7,
        Arc::clone(&cluster7.transport) as Arc<dyn ShardTransport>,
    )?;
    assert!(matches!(
        fabric7.plan_degraded_targets(SlabId(5), &[targets7[6].replica]),
        Err(Error::ResourceExhausted(_))
    ));

    // 4. Degraded planning, K = 5 healthy zone-a nodes: 1 failed node leaves 4 healthy
    // policy-matching nodes (auto profile RS(2,1)); if 2 of those 4 lack capacity (2 left),
    // degraded planning MUST fail closed rather than downgrading to RS(1,1).
    let mut targets5: Vec<ReplicaTarget> = (1..=5u8)
        .map(|i| {
            make_target(
                i,
                "zone-a",
                &format!("rack-{i}"),
                MediaClass::Nvme,
                TierRole::Hot,
            )
        })
        .collect();
    targets5[2].unavailable_bytes =
        targets5[2].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    targets5[3].unavailable_bytes =
        targets5[3].capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
    let dir5 = TempDir::new()?;
    let cluster5 = open_disk_cluster(dir5.path(), &targets5)?;
    let mut cfg5 = SlabConfig::new(targets5.clone());
    cfg5.primary_hint = Some(targets5[0].replica);
    cfg5.fault_tolerance = 1;
    cfg5.cache_budget_bytes = 0;
    cfg5.placement_policy.store(Arc::new(policy));
    let fabric5 = SlabFabric::new(
        cfg5,
        Arc::clone(&cluster5.transport) as Arc<dyn ShardTransport>,
    )?;
    assert!(matches!(
        fabric5.plan_degraded_targets(SlabId(6), &[targets5[4].replica]),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn insufficient_eligible_capacity_fails_closed_across_all_three_paths() -> Result<()> {
    let dir = TempDir::new()?;
    // K = 4 nodes; 3 of 4 have insufficient free bytes (< SLAB_STRIPE_ALIGN_BYTES).
    let mut targets: Vec<ReplicaTarget> = (1..=4u8)
        .map(|i| {
            let mut t = make_target(
                i,
                "zone-a",
                &format!("rack-{i}"),
                MediaClass::Nvme,
                TierRole::Hot,
            );
            if i >= 2 {
                t.unavailable_bytes = t.capacity_bytes - (SLAB_STRIPE_ALIGN_BYTES as u64 - 1);
            }
            t
        })
        .collect();
    let policy = PlacementPolicy {
        required_zone: Some("zone-a".into()),
        ..PlacementPolicy::default()
    };

    // Path 1: Normal placement fails closed (fault_tolerance=1, only 1 eligible node).
    assert!(matches!(
        plan_placement_with_policy(
            SlabId(1),
            &targets,
            None,
            Some(targets[0].replica),
            1,
            &policy
        ),
        Err(Error::ResourceExhausted(_))
    ));

    // Path 2: SlabFabric normal + degraded write-remap fail closed with zero staged shards.
    let cluster = open_disk_cluster(dir.path(), &targets)?;
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.placement_policy.store(Arc::new(policy.clone()));
    let fabric = SlabFabric::new(
        cfg,
        Arc::clone(&cluster.transport) as Arc<dyn ShardTransport>,
    )?;
    assert!(matches!(
        fabric.put(&structured_data(44, 64 * 1024)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(
        cluster.transport.list_local_shards()?.is_empty(),
        "failed capacity-exhausted write must leave zero staged shards"
    );
    assert!(matches!(
        fabric.plan_degraded_targets(SlabId(2), &[targets[1].replica]),
        Err(Error::ResourceExhausted(_))
    ));

    // Path 3: Replacement fails closed when only spare lacks capacity.
    targets[1].unavailable_bytes = 0;
    targets[2].unavailable_bytes = 0;
    // Now nodes 1,2,3 have capacity, node 4 does not.
    let plan = plan_placement_with_policy(
        SlabId(3),
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    assert_eq!(plan.profile, ErasureProfile::RS_2_1);
    let map = placement::ClusterMap::build(1, targets.clone(), Default::default())?;
    let exclude = BTreeSet::from([ReplicaId(plan.location.shards[2].replica)]);
    assert!(matches!(
        map.plan_replacement(
            &plan.location,
            SLAB_STRIPE_ALIGN_BYTES as u64,
            1,
            &[2],
            &policy,
            &exclude,
        ),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn topology_change_and_restart_failover_preserve_policy_and_zero_residual_shards_k4() -> Result<()>
{
    let dir = TempDir::new()?;
    // K = 4 nodes in zone-a + 2 decoy nodes in zone-b (6 total).
    let mut targets: Vec<ReplicaTarget> = (1..=6u8)
        .map(|i| {
            let zone = if i <= 4 { "zone-a" } else { "zone-b" };
            let rack = format!("rack-{zone}-{}", i % 2);
            make_target(i, zone, &rack, MediaClass::Nvme, TierRole::Hot)
        })
        .collect();
    let cluster = open_disk_cluster(dir.path(), &targets)?;
    let policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "k4-zone-a".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        failure_domain: Some("rack".into()),
        required_zone: Some("zone-a".into()),
        preferred_media_class: Some("nvme".into()),
        ..PlacementPolicyRecord::default()
    })?;

    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.meta_ring = Some(Arc::clone(&cluster.primary_ring));
    cfg.placement_policy.store(Arc::new(policy.clone()));

    let fabric = SlabFabric::new(
        cfg,
        Arc::clone(&cluster.transport) as Arc<dyn ShardTransport>,
    )?;
    let payload_a = structured_data(101, 96 * 1024);
    let ptr_a = fabric.put(&payload_a)?;
    fabric.seal_active_slab()?;

    // Topology update: mark node-04 unhealthy; remaining 3 zone-a nodes still satisfy RS(2,1).
    targets[3].unhealthy = true;
    fabric.update_targets(targets.clone(), None)?;
    let payload_b = structured_data(202, 96 * 1024);
    let ptr_b = fabric.put(&payload_b)?;
    fabric.seal_active_slab()?;
    for slab_id in [ptr_a.slab_id, ptr_b.slab_id] {
        for stripe in fabric.directory().slab_stripes(slab_id) {
            for shard in &stripe.location.shards {
                let t = targets
                    .iter()
                    .find(|t| t.replica.0 == shard.replica)
                    .unwrap();
                assert_eq!(t.zone.as_deref(), Some("zone-a"));
            }
        }
    }

    // Drop fabric and simulate restart + primary failover to node-02 (index 1).
    drop(fabric);
    drop(cluster.primary_ring);
    drop(cluster.transport);

    let (reopened_transport, primary_ring) = reopen_disk_cluster(&cluster.paths, 0)?;
    // Bring node-04 back healthy after restart so the promoted primary (node-02) has all 4
    // zone-a nodes for normal placement, replacement, and mid-write degraded remapping.
    targets[3].unhealthy = false;
    let faulty_reopened = Arc::new(FaultyWriteTransport {
        inner: Arc::clone(&reopened_transport),
        fail_writes: Mutex::new(BTreeSet::new()),
    });
    let mut cfg2 = SlabConfig::new(targets.clone());
    cfg2.primary_hint = Some(targets[1].replica);
    cfg2.fault_tolerance = 1;
    cfg2.cache_budget_bytes = 0;
    cfg2.meta_ring = Some(primary_ring);
    cfg2.placement_policy.store(Arc::new(policy.clone()));

    let restarted = SlabFabric::new(
        cfg2,
        Arc::clone(&faulty_reopened) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(restarted.get(&ptr_a)?.as_ref(), payload_a.as_slice());
    assert_eq!(restarted.get(&ptr_b)?.as_ref(), payload_b.as_slice());

    // 1. Successful write under the restarted/promoted primary (node-02).
    let payload_c = structured_data(303, 96 * 1024);
    let ptr_c = restarted.put(&payload_c)?;
    restarted.seal_active_slab()?;
    let stripes_c = restarted.directory().slab_stripes(ptr_c.slab_id);
    assert_eq!(stripes_c.len(), 1);
    assert_eq!(stripes_c[0].header.profile, ErasureProfile::RS_2_1);
    assert_eq!(
        stripes_c[0].location.primary_replica, targets[1].replica.0,
        "promoted primary node-02 must own Shard 0 after failover"
    );
    for shard in &stripes_c[0].location.shards {
        let t = targets
            .iter()
            .find(|t| t.replica.0 == shard.replica)
            .unwrap();
        assert_eq!(t.zone.as_deref(), Some("zone-a"));
    }
    assert_eq!(restarted.get(&ptr_c)?.as_ref(), payload_c.as_slice());

    // 2. Replacement planning under the restarted/promoted primary stays in zone-a.
    let snap = restarted.topology_snapshot()?;
    let exclude_c = BTreeSet::from([ReplicaId(stripes_c[0].location.shards[2].replica)]);
    let replaced = snap.plan_replacement(
        &stripes_c[0].location,
        SLAB_STRIPE_ALIGN_BYTES as u64,
        2,
        &[2],
        &policy,
        &exclude_c,
    )?;
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].target.zone.as_deref(), Some("zone-a"));
    assert_ne!(
        replaced[0].target.replica,
        ReplicaId(stripes_c[0].location.shards[2].replica)
    );

    // 3. Successful degraded write-remap after restart: fail one zone-a target mid-write.
    // Must remap to the remaining 3 zone-a nodes and clean up the failed attempt's staged shards.
    let remap_fail_rep = ReplicaId(stripes_c[0].location.shards[2].replica);
    faulty_reopened.fail_writes.lock().insert(remap_fail_rep);
    let payload_d = structured_data(404, 96 * 1024);
    let ptr_d = restarted.put(&payload_d)?;
    restarted.seal_active_slab()?;
    let stripes_d = restarted.directory().slab_stripes(ptr_d.slab_id);
    assert_eq!(stripes_d.len(), 1);
    assert_eq!(stripes_d[0].header.profile, ErasureProfile::RS_2_1);
    for shard in &stripes_d[0].location.shards {
        let rep = ReplicaId(shard.replica);
        assert_ne!(rep, remap_fail_rep);
        let t = targets.iter().find(|t| t.replica == rep).unwrap();
        assert_eq!(t.zone.as_deref(), Some("zone-a"));
    }
    let live_slabs = BTreeSet::from([ptr_a.slab_id, ptr_b.slab_id, ptr_c.slab_id, ptr_d.slab_id]);
    for shard in reopened_transport.list_local_shards()? {
        assert!(
            live_slabs.contains(&shard.slab_id),
            "unexpected residual staged shard {:?} after post-restart degraded remap",
            shard.slab_id
        );
    }

    // 4. Real mid-write failure during BOTH the initial attempt and the degraded retry_fresh_slab:
    // restore all 4 zone-a nodes in topology, then inject write faults on one initially planned
    // target AND on the 4th zone-a spare selected by plan_degraded_targets. Both partial writes
    // must fail closed with zero residual staged shards and without deleting live extents.
    restarted.update_targets(targets.clone(), None)?;
    let next_slab = restarted.active_slab_id();
    let next_plan = plan_placement_with_policy(
        next_slab,
        &targets,
        None,
        Some(targets[1].replica),
        1,
        &policy,
    )?;
    let attempt1_fail = next_plan.targets[2].replica;
    let retry_spare_fail = targets[0..4]
        .iter()
        .find(|t| !next_plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th zone-a spare")
        .replica;
    {
        let mut guard = faulty_reopened.fail_writes.lock();
        guard.clear();
        guard.insert(attempt1_fail);
        guard.insert(retry_spare_fail);
    }
    let shards_before_fail = reopened_transport.list_local_shards()?;
    assert!(matches!(
        restarted.put(&structured_data(505, 96 * 1024)),
        Err(Error::ResourceExhausted(_))
    ));
    let shards_after_fail = reopened_transport.list_local_shards()?;
    assert_eq!(
        shards_after_fail, shards_before_fail,
        "failed post-restart mid-write remap must leave zero residual staged shards"
    );
    // Clear transient write faults and verify all live extents remain intact and readable.
    faulty_reopened.fail_writes.lock().clear();
    restarted.update_targets(targets.clone(), None)?;
    assert_eq!(restarted.get(&ptr_a)?.as_ref(), payload_a.as_slice());
    assert_eq!(restarted.get(&ptr_b)?.as_ref(), payload_b.as_slice());
    assert_eq!(restarted.get(&ptr_c)?.as_ref(), payload_c.as_slice());
    assert_eq!(restarted.get(&ptr_d)?.as_ref(), payload_d.as_slice());

    // Release all live extents and retire all committed slabs -> assert zero residual physical shards.
    restarted.release(&ptr_a)?;
    restarted.release(&ptr_b)?;
    restarted.release(&ptr_c)?;
    restarted.release(&ptr_d)?;
    for slab_id in [ptr_a.slab_id, ptr_b.slab_id, ptr_c.slab_id, ptr_d.slab_id] {
        if let Some(loc) = restarted.retire_slab_for_gc(slab_id)? {
            for shard in &loc.shards {
                reopened_transport.delete_shard(ReplicaId(shard.replica), slab_id, shard.index)?;
            }
            restarted.prune_retired_slab(slab_id);
        }
    }
    assert_eq!(restarted.cas_index().total_bytes(), 0);
    assert!(
        reopened_transport.list_local_shards()?.is_empty(),
        "expected zero residual physical shards after slab retirement"
    );
    Ok(())
}
