//! Cross-path placement invariant tests for issue #1075:
//! normal initial placement, degraded write-remap, and replacement/healing
//! must enforce identical required-attribute, tier, capacity, and failure-domain
//! invariants via `crates/placement`, including across topology updates and
//! restart/failover (`K >= 4`) with zero residual staged shard data.

use super::{
    BlockTransport, ErasureProfile, SLAB_STRIPE_ALIGN_BYTES, ShardTransport, SlabConfig,
    SlabDescribePayload, SlabFabric, batch::with_before_commit_hook, format::SlabShardStripeFrame,
    plan_placement_with_policy, stripe_commit::with_before_wal_commit_hook,
};
use crate::placement_policy::placement_policy_from_record;
use contracts::{
    controller::PlacementPolicyRecord,
    replication::{ErasurePolicy, ErasureScheme, ReplicaId},
    slab::{SlabId, SlabPort},
};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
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

#[derive(Clone, Copy)]
enum AppendFault {
    FailBeforeWrite,
    PersistThenUnknown,
}

#[derive(Default)]
struct ScriptedFaults {
    /// `(replica, slab_filter, stripe_index_filter)` -> fault action.
    append_rules: Vec<(ReplicaId, Option<SlabId>, Option<u32>, AppendFault)>,
    fail_other_slabs_on: BTreeSet<(SlabId, ReplicaId)>,
    fail_deletes: BTreeSet<ReplicaId>,
    persisted_appends: Vec<(ReplicaId, SlabId, u32)>,
    persisted_then_unknown: usize,
    failed_deletes: usize,
}

/// Transport wrapper intentionally inheriting default sequential `ShardTransport::append_batch`
/// so partial multi-stripe persistence, ambiguous `OutcomeUnknown` writes, and delete failures
/// are exercised deterministically.
struct ScriptedFaultTransport {
    inner: Arc<BlockTransport>,
    faults: Mutex<ScriptedFaults>,
}

impl ScriptedFaultTransport {
    fn new(inner: Arc<BlockTransport>) -> Self {
        Self {
            inner,
            faults: Mutex::new(ScriptedFaults::default()),
        }
    }
}

impl ShardTransport for ScriptedFaultTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let stripe_index = SlabShardStripeFrame::decode(stripe_header)?
            .header
            .stripe_index;
        let action = {
            let f = self.faults.lock();
            if f.fail_other_slabs_on
                .iter()
                .any(|&(excluded, rep)| rep == replica && slab_id != excluded)
            {
                Some(AppendFault::FailBeforeWrite)
            } else {
                f.append_rules
                    .iter()
                    .find(|&&(rep, sid, sidx, _)| {
                        rep == replica
                            && sid.is_none_or(|s| s == slab_id)
                            && sidx.is_none_or(|i| i == stripe_index)
                    })
                    .map(|&(_, _, _, act)| act)
            }
        };
        match action {
            Some(AppendFault::FailBeforeWrite) => Err(Error::Io(std::io::Error::other(
                "injected pre-append write failure",
            ))),
            Some(AppendFault::PersistThenUnknown) => {
                // Persist physical bytes first, then return an ambiguous OutcomeUnknown error.
                let _ = self.inner.append_stripe(
                    replica,
                    slab_id,
                    shard_index,
                    segment_header,
                    stripe_header,
                    data,
                )?;
                let mut f = self.faults.lock();
                f.persisted_appends.push((replica, slab_id, stripe_index));
                f.persisted_then_unknown += 1;
                Err(Error::OutcomeUnknown(
                    "injected ambiguous post-persist write outcome".into(),
                ))
            }
            None => {
                let off = self.inner.append_stripe(
                    replica,
                    slab_id,
                    shard_index,
                    segment_header,
                    stripe_header,
                    data,
                )?;
                self.faults
                    .lock()
                    .persisted_appends
                    .push((replica, slab_id, stripe_index));
                Ok(off)
            }
        }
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
        {
            let mut f = self.faults.lock();
            if f.fail_deletes.contains(&replica) {
                f.failed_deletes += 1;
                return Err(Error::Io(std::io::Error::other(
                    "injected transient delete_shard failure",
                )));
            }
        }
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        self.inner.describe_slab(replica, slab_id)
    }
}

#[test]
fn concurrent_stripe_abort_preserves_in_flight_sibling_and_reclaims_when_both_abort() -> Result<()>
{
    let dir = TempDir::new()?;
    let targets: Vec<ReplicaTarget> = (1..=4u8)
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
    let cluster = open_disk_cluster(dir.path(), &targets)?;
    let transport = Arc::new(ScriptedFaultTransport::new(Arc::clone(&cluster.transport)));
    let policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "concurrent-cleanup-k4".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        required_zone: Some("zone-a".into()),
        ..PlacementPolicyRecord::default()
    })?;
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.meta_ring = Some(Arc::clone(&cluster.primary_ring));
    cfg.placement_policy.store(Arc::new(policy.clone()));

    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn ShardTransport>,
    )?);

    // Part A: Two concurrent batches pack stripes 0 and 1 into the SAME slab S.
    // Writer 2 physically appends all 3 shards of stripe 1 and pauses BEFORE MetaWal publication
    // (StripeDir is still empty for S). Writer 1 fails stripe 0 quorum + degraded retry and runs
    // cleanup while Writer 2 is paused. Cleanup MUST NOT delete S; Writer 2 must commit, remain
    // readable, and survive restart.
    let shared_slab = fabric.active_slab_id();
    let plan = plan_placement_with_policy(
        shared_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let fail_rep = plan.targets[2].replica;
    let spare_rep = targets
        .iter()
        .find(|t| !plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th spare replica")
        .replica;
    {
        let mut f = transport.faults.lock();
        f.append_rules.push((
            fail_rep,
            Some(shared_slab),
            Some(0),
            AppendFault::FailBeforeWrite,
        ));
        f.fail_other_slabs_on.insert((shared_slab, spare_rep));
    }

    #[derive(Default)]
    struct GateA {
        w1_packed: bool,
        w2_staged: bool,
        allow_w2_commit: bool,
    }
    let gate_a = Arc::new((Mutex::new(GateA::default()), Condvar::new()));
    let payload_0 = structured_data(701, SLAB_STRIPE_ALIGN_BYTES);
    let payload_1 = structured_data(702, SLAB_STRIPE_ALIGN_BYTES);

    let f1 = Arc::clone(&fabric);
    let g1 = Arc::clone(&gate_a);
    let p0 = payload_0.clone();
    let w1 = std::thread::spawn(move || {
        with_before_commit_hook(
            move |_| {
                let mut st = g1.0.lock();
                st.w1_packed = true;
                g1.1.notify_all();
                while !st.w2_staged {
                    g1.1.wait(&mut st);
                }
            },
            || f1.put(&p0),
        )
    });

    let f2 = Arc::clone(&fabric);
    let g2 = Arc::clone(&gate_a);
    let p1 = payload_1.clone();
    let w2 = std::thread::spawn(move || {
        {
            let mut st = g2.0.lock();
            while !st.w1_packed {
                g2.1.wait(&mut st);
            }
        }
        with_before_wal_commit_hook(
            move || {
                let mut st = g2.0.lock();
                st.w2_staged = true;
                g2.1.notify_all();
                while !st.allow_w2_commit {
                    g2.1.wait(&mut st);
                }
            },
            || f2.put(&p1),
        )
    });

    let w1_res = w1.join().expect("writer 1 thread");
    assert!(
        w1_res.is_err(),
        "writer 1 stripe 0 must fail quorum and degraded retry"
    );
    assert!(
        fabric.directory().locate_arc(shared_slab).is_none(),
        "writer 2 must still be paused before MetaWal/StripeDir publication"
    );
    let shards_while_w2_paused: Vec<_> = cluster
        .transport
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id == shared_slab)
        .collect();
    assert_eq!(
        shards_while_w2_paused.len(),
        3,
        "stripe 0 cleanup must NOT delete in-flight sibling writer 2's staged shards"
    );
    let other_shards_while_w2_paused: Vec<_> = cluster
        .transport
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id != shared_slab)
        .collect();
    assert!(
        other_shards_while_w2_paused.is_empty(),
        "writer 1's own failed degraded retry slab must already be cleaned up"
    );

    {
        let mut st = gate_a.0.lock();
        st.allow_w2_commit = true;
        gate_a.1.notify_all();
    }
    let ptr1 = w2.join().expect("writer 2 thread")?;
    assert_eq!(ptr1.slab_id, shared_slab);
    assert_eq!(fabric.get(&ptr1)?.as_ref(), payload_1.as_slice());
    assert_eq!(fabric.pending_shard_delete_count(), 0);

    // Part B: Both concurrent writers on a fresh slab S2 abort.
    // S2 must remain intact while writer 2 still holds its write pin, then be completely deleted
    // once the last writer finishes with zero live stripes.
    transport.faults.lock().append_rules.clear();
    transport.faults.lock().fail_other_slabs_on.clear();
    fabric.update_targets(targets.clone(), None)?;
    let slab2 = fabric.active_slab_id();
    assert_ne!(slab2, shared_slab);
    let plan2 =
        plan_placement_with_policy(slab2, &targets, None, Some(targets[0].replica), 1, &policy)?;
    let fail_rep2 = plan2.targets[2].replica;
    let spare_rep2 = targets
        .iter()
        .find(|t| !plan2.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th spare replica for slab2")
        .replica;
    {
        let mut f = transport.faults.lock();
        f.append_rules
            .push((fail_rep2, Some(slab2), None, AppendFault::FailBeforeWrite));
        f.fail_other_slabs_on.insert((slab2, spare_rep2));
    }

    #[derive(Default)]
    struct GateB {
        w1_packed: bool,
        w2_packed: bool,
        allow_w2_run: bool,
    }
    let gate_b = Arc::new((Mutex::new(GateB::default()), Condvar::new()));
    let f1b = Arc::clone(&fabric);
    let g1b = Arc::clone(&gate_b);
    let w1b = std::thread::spawn(move || {
        let data = structured_data(703, SLAB_STRIPE_ALIGN_BYTES);
        with_before_commit_hook(
            move |_| {
                let mut st = g1b.0.lock();
                st.w1_packed = true;
                g1b.1.notify_all();
                while !st.w2_packed {
                    g1b.1.wait(&mut st);
                }
            },
            || f1b.put(&data),
        )
    });
    let f2b = Arc::clone(&fabric);
    let g2b = Arc::clone(&gate_b);
    let w2b = std::thread::spawn(move || {
        {
            let mut st = g2b.0.lock();
            while !st.w1_packed {
                g2b.1.wait(&mut st);
            }
        }
        let data = structured_data(704, SLAB_STRIPE_ALIGN_BYTES);
        with_before_commit_hook(
            move |_| {
                let mut st = g2b.0.lock();
                st.w2_packed = true;
                g2b.1.notify_all();
                while !st.allow_w2_run {
                    g2b.1.wait(&mut st);
                }
            },
            || f2b.put(&data),
        )
    });

    assert!(w1b.join().expect("writer 1b thread").is_err());
    let slab2_shards_mid_abort: Vec<_> = cluster
        .transport
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id == slab2)
        .collect();
    assert_eq!(
        slab2_shards_mid_abort.len(),
        2,
        "abandoned slab2 must NOT be deleted while sibling writer 2b still holds a write pin"
    );

    {
        let mut st = gate_b.0.lock();
        st.allow_w2_run = true;
        gate_b.1.notify_all();
    }
    assert!(w2b.join().expect("writer 2b thread").is_err());
    let remaining_shards: Vec<_> = cluster.transport.list_local_shards()?;
    assert!(
        remaining_shards.iter().all(|s| s.slab_id == shared_slab),
        "abandoned slab2 must leave zero residual shards once all writers finish; found {remaining_shards:?}"
    );
    assert_eq!(remaining_shards.len(), 3);
    assert_eq!(fabric.get(&ptr1)?.as_ref(), payload_1.as_slice());

    // Restart and verify writer 2's committed stripe remains durable and recoverable.
    drop(fabric);
    drop(transport);
    drop(cluster.primary_ring);
    drop(cluster.transport);

    let (reopened_transport, primary_ring) = reopen_disk_cluster(&cluster.paths, 0)?;
    let mut cfg2 = SlabConfig::new(targets);
    cfg2.primary_hint = Some(cfg2.targets[0].replica);
    cfg2.fault_tolerance = 1;
    cfg2.cache_budget_bytes = 0;
    cfg2.meta_ring = Some(primary_ring);
    cfg2.placement_policy.store(Arc::new(policy));
    let restarted = SlabFabric::new(
        cfg2,
        Arc::clone(&reopened_transport) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(restarted.get(&ptr1)?.as_ref(), payload_1.as_slice());
    let shards_after_restart = reopened_transport.list_local_shards()?;
    assert_eq!(shards_after_restart.len(), 3);
    assert!(
        shards_after_restart
            .iter()
            .all(|s| s.slab_id == shared_slab)
    );
    Ok(())
}

#[test]
fn multi_stripe_partial_append_unknown_outcome_and_delete_retry_recovery() -> Result<()> {
    let dir = TempDir::new()?;
    let targets: Vec<ReplicaTarget> = (1..=4u8)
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
    let cluster = open_disk_cluster(dir.path(), &targets)?;
    let transport = Arc::new(ScriptedFaultTransport::new(Arc::clone(&cluster.transport)));
    let policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "partial-append-k4".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        required_zone: Some("zone-a".into()),
        ..PlacementPolicyRecord::default()
    })?;
    let mut cfg = SlabConfig::new(targets.clone());
    cfg.primary_hint = Some(targets[0].replica);
    cfg.fault_tolerance = 1;
    cfg.cache_budget_bytes = 0;
    cfg.meta_ring = Some(Arc::clone(&cluster.primary_ring));
    cfg.placement_policy.store(Arc::new(policy.clone()));

    let fabric = SlabFabric::new(cfg, Arc::clone(&transport) as Arc<dyn ShardTransport>)?;

    // 1. Commit stripe 0 into S_live and keep S_live unsealed so subsequent writes target stripe 1.
    let payload_live = structured_data(801, SLAB_STRIPE_ALIGN_BYTES);
    let ptr_live = fabric.put(&payload_live)?;
    let live_slab = ptr_live.slab_id;
    assert_eq!(fabric.active_slab_id(), live_slab);

    // 2. Fail nonzero stripe (stripe 1) on S_live AND return an ambiguous OutcomeUnknown AFTER
    // persisting physical bytes on the degraded retry slab's spare replica.
    // S_live MUST be preserved untouched; the failed retry slab MUST have zero residual shards.
    let live_plan = plan_placement_with_policy(
        live_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let live_fail_rep = live_plan.targets[2].replica;
    let live_spare_rep = targets
        .iter()
        .find(|t| !live_plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th spare")
        .replica;
    {
        let mut f = transport.faults.lock();
        f.append_rules.push((
            live_fail_rep,
            Some(live_slab),
            Some(1),
            AppendFault::FailBeforeWrite,
        ));
        f.append_rules
            .push((live_spare_rep, None, None, AppendFault::PersistThenUnknown));
    }
    assert!(
        fabric
            .put(&structured_data(802, SLAB_STRIPE_ALIGN_BYTES))
            .is_err()
    );
    assert!(
        transport.faults.lock().persisted_then_unknown >= 1,
        "degraded retry must have persisted physical bytes before returning OutcomeUnknown"
    );
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    let shards_after_step2 = cluster.transport.list_local_shards()?;
    assert_eq!(shards_after_step2.len(), 3);
    assert!(
        shards_after_step2.iter().all(|s| s.slab_id == live_slab),
        "failed nonzero stripe + ambiguous post-persist retry must preserve live slab and leave zero retry residuals; found {shards_after_step2:?}"
    );

    // 3. Multi-stripe fresh-slab abort with default sequential `ShardTransport::append_batch`:
    // replica 2 persists stripe 0 on disk, then fails on stripe 1 (so `append_batch` returns Err
    // and discards stripe 0's offset); spare replica fails degraded retry.
    // ALL shards (including the partially persisted shard on replica 2) must be cleaned up.
    {
        let mut f = transport.faults.lock();
        f.append_rules.clear();
        f.fail_other_slabs_on.clear();
    }
    fabric.update_targets(targets.clone(), None)?;
    let multi_slab = fabric.active_slab_id();
    assert_ne!(multi_slab, live_slab);
    let multi_plan = plan_placement_with_policy(
        multi_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let multi_fail_rep = multi_plan.targets[2].replica;
    let multi_spare_rep = targets
        .iter()
        .find(|t| !multi_plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th spare for multi_slab")
        .replica;
    {
        let mut f = transport.faults.lock();
        // Stripe 0 on multi_fail_rep succeeds physically; stripe 1 fails inside append_batch.
        f.append_rules.push((
            multi_fail_rep,
            Some(multi_slab),
            Some(1),
            AppendFault::FailBeforeWrite,
        ));
        f.fail_other_slabs_on.insert((multi_slab, multi_spare_rep));
    }
    let chunk_a = structured_data(803, SLAB_STRIPE_ALIGN_BYTES);
    let chunk_b = structured_data(804, SLAB_STRIPE_ALIGN_BYTES);
    assert!(
        fabric
            .put_batch(&[
                (chunk_a.as_slice(), model::cdc::Sketch::ZERO),
                (chunk_b.as_slice(), model::cdc::Sketch::ZERO),
            ])
            .is_err()
    );
    assert!(
        transport
            .faults
            .lock()
            .persisted_appends
            .contains(&(multi_fail_rep, multi_slab, 0)),
        "multi_fail_rep must have physically persisted stripe 0 before failing stripe 1 in append_batch"
    );
    let shards_after_step3 = cluster.transport.list_local_shards()?;
    assert_eq!(shards_after_step3.len(), 3);
    assert!(
        shards_after_step3.iter().all(|s| s.slab_id == live_slab),
        "partial multi-stripe append_batch failure must leave zero abandoned shards across all replicas; found {shards_after_step3:?}"
    );
    assert_eq!(fabric.pending_shard_delete_count(), 0);
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());

    // 4. Delete failure retryability + durable recovery across restart:
    // repeat a multi-stripe partial-append abort while injecting a transient delete_shard failure
    // on replica 0. Healthy replicas clean up immediately; replica 0 remains durably queued in
    // MetaWal pending_deletes and is automatically reaped on restart once the fault clears.
    {
        let mut f = transport.faults.lock();
        f.append_rules.clear();
        f.fail_other_slabs_on.clear();
    }
    fabric.update_targets(targets.clone(), None)?;
    let retry_slab = fabric.active_slab_id();
    let retry_plan = plan_placement_with_policy(
        retry_slab,
        &targets,
        None,
        Some(targets[0].replica),
        1,
        &policy,
    )?;
    let retry_fail_rep = retry_plan.targets[2].replica;
    let retry_delete_fail_rep = retry_plan.targets[0].replica;
    let retry_spare_rep = targets
        .iter()
        .find(|t| !retry_plan.targets.iter().any(|p| p.replica == t.replica))
        .expect("4th spare for retry_slab")
        .replica;
    {
        let mut f = transport.faults.lock();
        f.append_rules.push((
            retry_fail_rep,
            Some(retry_slab),
            Some(1),
            AppendFault::FailBeforeWrite,
        ));
        f.fail_other_slabs_on.insert((retry_slab, retry_spare_rep));
        f.fail_deletes.insert(retry_delete_fail_rep);
    }
    let chunk_c = structured_data(805, SLAB_STRIPE_ALIGN_BYTES);
    let chunk_d = structured_data(806, SLAB_STRIPE_ALIGN_BYTES);
    assert!(
        fabric
            .put_batch(&[
                (chunk_c.as_slice(), model::cdc::Sketch::ZERO),
                (chunk_d.as_slice(), model::cdc::Sketch::ZERO),
            ])
            .is_err()
    );
    assert!(
        transport
            .faults
            .lock()
            .persisted_appends
            .contains(&(retry_fail_rep, retry_slab, 0)),
        "retry_fail_rep must have physically persisted stripe 0 before failing stripe 1"
    );
    assert!(
        transport.faults.lock().failed_deletes >= 1,
        "delete_shard fault must have fired on retry_delete_fail_rep"
    );
    assert!(
        fabric.pending_shard_delete_count() >= 1,
        "failed shard delete must remain durably queued for retry"
    );
    let pending_before_restart: Vec<_> = cluster
        .transport
        .list_local_shards()?
        .into_iter()
        .filter(|s| s.slab_id != live_slab)
        .collect();
    assert!(
        !pending_before_restart.is_empty()
            && pending_before_restart
                .iter()
                .all(|s| s.replica == retry_delete_fail_rep),
        "only the delete-failing replica should retain uncleaned shards before retry; found {pending_before_restart:?}"
    );
    assert_eq!(fabric.get(&ptr_live)?.as_ref(), payload_live.as_slice());

    // Drop fabric and reopen from MetaWal with delete fault cleared -> startup replay reaps all
    // pending deletes cleanly while preserving live_slab.
    drop(fabric);
    drop(transport);
    drop(cluster.primary_ring);
    drop(cluster.transport);

    let (reopened_transport, primary_ring) = reopen_disk_cluster(&cluster.paths, 0)?;
    let mut cfg2 = SlabConfig::new(targets);
    cfg2.primary_hint = Some(cfg2.targets[0].replica);
    cfg2.fault_tolerance = 1;
    cfg2.cache_budget_bytes = 0;
    cfg2.meta_ring = Some(primary_ring);
    cfg2.placement_policy.store(Arc::new(policy));
    let restarted = SlabFabric::new(
        cfg2,
        Arc::clone(&reopened_transport) as Arc<dyn ShardTransport>,
    )?;
    assert_eq!(
        restarted.pending_shard_delete_count(),
        0,
        "restart replay must drain all durably queued abandoned shard deletes"
    );
    let shards_after_restart = reopened_transport.list_local_shards()?;
    assert_eq!(shards_after_restart.len(), 3);
    assert!(
        shards_after_restart.iter().all(|s| s.slab_id == live_slab),
        "expected zero abandoned shards after restart recovery; found {shards_after_restart:?}"
    );
    assert_eq!(restarted.get(&ptr_live)?.as_ref(), payload_live.as_slice());
    Ok(())
}
