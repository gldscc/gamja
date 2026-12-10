//! Regression tests: one immutable per-sweep snapshot drives repair planning and candidate
//! acceptance across peer-loss and peer-recovery transitions without a topology revision bump.

use super::{
    probe::SlabProbe,
    repair::{PlanSlabInput, plan_slab_assignments},
    snapshot::SweepSnapshot,
};
use crate::{
    SlabConfig,
    slab::{ShardTransport, SlabDescribePayload, SlabFabric},
    test_support::{make_target, sim_offline},
};
use contracts::{
    replication::{BrakeReason, ReplicaId},
    slab::{ShardLoc, SlabId, SlabLoc},
};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::{ClusterMap, replication::ReplicaTarget};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const SHARD_BYTES: u64 = 65_536;

/// Transport whose liveness flips without any control-plane topology revision.
#[derive(Default)]
struct LivenessTransport {
    down: Mutex<BTreeSet<ReplicaId>>,
}

impl LivenessTransport {
    fn set_down(&self, replica: ReplicaId, down: bool) {
        let mut set = self.down.lock();
        if down {
            set.insert(replica);
        } else {
            set.remove(&replica);
        }
    }
}

impl ShardTransport for LivenessTransport {
    fn append_stripe(
        &self,
        _: ReplicaId,
        _: SlabId,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<u64> {
        unreachable!("snapshot capture must not append shard data")
    }

    fn read_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: usize) -> Result<Vec<u8>> {
        unreachable!("snapshot capture must not read shard data")
    }

    fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
        unreachable!("snapshot capture must not repair shard data")
    }

    fn delete_shard(&self, _: ReplicaId, _: SlabId, _: u8) -> Result<()> {
        unreachable!("snapshot capture must not delete shard data")
    }

    fn describe_slab(&self, replica: ReplicaId, _: SlabId) -> Result<Option<SlabDescribePayload>> {
        if self.down.lock().contains(&replica) {
            return Err(sim_offline("peer down"));
        }
        Ok(None)
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        !self.down.lock().contains(&replica)
    }
}

fn six_targets() -> Vec<ReplicaTarget> {
    (1..=6u8)
        .map(|i| make_target(i, &format!("rack-{i}")))
        .collect()
}

fn fabric_with(config: SlabConfig) -> Result<(SlabFabric, Arc<LivenessTransport>)> {
    let transport = Arc::new(LivenessTransport::default());
    let fabric = SlabFabric::new(config, transport.clone())?;
    Ok((fabric, transport))
}

/// Slab with shards on targets 1..=3 whose shard 0 (on target 1) is unreachable.
fn degraded_slab(targets: &[ReplicaTarget]) -> (SlabLoc, SlabProbe) {
    let location = SlabLoc {
        slab_id: SlabId(9),
        primary_node: targets[0].node.clone(),
        primary_replica: targets[0].replica.0,
        shards: targets[..3]
            .iter()
            .enumerate()
            .map(|(idx, t)| ShardLoc {
                index: idx as u8,
                replica: t.replica.0,
                node: t.node.clone(),
            })
            .collect(),
    };
    let probe = SlabProbe {
        present: vec![false, true, true],
        corrupt_online: Vec::new(),
        missing_or_unreachable: vec![0],
        not_found_online: BTreeSet::new(),
    };
    (location, probe)
}

fn plan(
    fabric: &SlabFabric,
    snapshot: &SweepSnapshot,
    location: &SlabLoc,
    probe: &SlabProbe,
) -> Result<std::result::Result<Vec<ReplicaId>, BrakeReason>> {
    let policy = fabric.placement_policy();
    let planned = plan_slab_assignments(&PlanSlabInput {
        snapshot,
        policy: &policy,
        location,
        shard_bytes: SHARD_BYTES,
        epoch: 1,
        probe,
        eligible_missing: &[0],
    })?;
    Ok(planned.map(|assignments| assignments.iter().map(|a| a.replica).collect()))
}

fn planned_replicas(
    fabric: &SlabFabric,
    snapshot: &SweepSnapshot,
    location: &SlabLoc,
    probe: &SlabProbe,
) -> Result<Vec<ReplicaId>> {
    Ok(plan(fabric, snapshot, location, probe)?.expect("snapshot has an eligible spare"))
}

#[test]
fn peer_loss_then_recovery_without_revision_drives_planning_and_acceptance() -> Result<()> {
    let targets = six_targets();
    let (fabric, transport) = fabric_with(SlabConfig::new(targets.clone()))?;
    let (location, probe) = degraded_slab(&targets);

    let healthy = SweepSnapshot::capture(&fabric)?;
    let baseline = planned_replicas(&fabric, &healthy, &location, &probe)?;
    assert_eq!(baseline.len(), 1);
    let chosen = baseline[0];
    assert!(healthy.is_eligible(chosen));

    // Peer loss: the cached control-plane topology still reports `chosen` healthy.
    transport.set_down(chosen, true);
    assert!(
        fabric
            .topology_snapshot()?
            .target_by_replica(chosen)
            .is_some_and(|t| !t.unhealthy)
    );
    let lost = SweepSnapshot::capture(&fabric)?;
    assert_eq!(lost.cluster_map().epoch(), healthy.cluster_map().epoch());
    assert!(!lost.is_reachable(chosen));
    assert!(!lost.is_eligible(chosen));
    assert!(
        lost.cluster_map()
            .target_by_replica(chosen)
            .is_some_and(|t| t.unhealthy)
    );
    let rerouted = planned_replicas(&fabric, &lost, &location, &probe)?;
    assert_eq!(rerouted.len(), 1);
    assert_ne!(rerouted[0], chosen);
    assert!(lost.is_eligible(rerouted[0]));

    // Peer recovery: still no revision bump, and the recovered peer is planned again.
    transport.set_down(chosen, false);
    let recovered = SweepSnapshot::capture(&fabric)?;
    assert_eq!(
        recovered.cluster_map().epoch(),
        healthy.cluster_map().epoch()
    );
    assert!(recovered.is_eligible(chosen));
    assert_eq!(
        planned_replicas(&fabric, &recovered, &location, &probe)?,
        baseline
    );
    Ok(())
}

#[test]
fn peer_loss_of_every_spare_brakes_instead_of_accepting_a_dead_target() -> Result<()> {
    let targets = six_targets();
    let (fabric, transport) = fabric_with(SlabConfig::new(targets.clone()))?;
    let (location, probe) = degraded_slab(&targets);
    for spare in &targets[3..] {
        transport.set_down(spare.replica, true);
    }

    let snapshot = SweepSnapshot::capture(&fabric)?;
    assert_eq!(
        plan(&fabric, &snapshot, &location, &probe)?,
        Err(BrakeReason::InsufficientHealthyTargets)
    );
    Ok(())
}

#[test]
fn cached_revision_epoch_is_kept_but_never_overrides_liveness() -> Result<()> {
    let targets = six_targets();
    let stale_map = ClusterMap::build(7, targets.clone(), BTreeMap::new())?;
    // The control plane already marks target 5 unhealthy; the cached map still says healthy.
    let mut configured = targets.clone();
    configured[4].unhealthy = true;
    let mut config = SlabConfig::new(configured);
    config.cluster_map = Some(stale_map);
    let (fabric, transport) = fabric_with(config)?;
    transport.set_down(targets[5].replica, true);

    let snapshot = SweepSnapshot::capture(&fabric)?;
    assert_eq!(snapshot.cluster_map().epoch(), 7);
    assert!(!snapshot.is_eligible(targets[4].replica));
    assert!(!snapshot.is_eligible(targets[5].replica));
    assert!(snapshot.is_eligible(targets[3].replica));

    let (location, probe) = degraded_slab(&targets);
    let chosen = planned_replicas(&fabric, &snapshot, &location, &probe)?;
    assert_eq!(chosen, [targets[3].replica]);
    Ok(())
}

#[test]
fn probes_only_demote_and_unknown_replicas_are_unreachable() -> Result<()> {
    let mut targets = six_targets();
    targets[0].unhealthy = true;
    targets[1].draining = true;
    let (fabric, _transport) = fabric_with(SlabConfig::new(targets.clone()))?;

    let snapshot = SweepSnapshot::capture(&fabric)?;
    // A healthy transport never lifts control-plane `unhealthy`.
    assert!(!snapshot.is_reachable(targets[0].replica));
    // Draining peers stay readable but never receive repair writes.
    assert!(snapshot.is_reachable(targets[1].replica));
    assert!(!snapshot.is_eligible(targets[1].replica));
    // A replica outside the validated topology is neither readable nor writable.
    let unknown = make_target(42, "rack-42").replica;
    assert!(!snapshot.is_reachable(unknown));
    assert!(!snapshot.is_eligible(unknown));
    Ok(())
}

#[test]
fn cached_map_with_foreign_membership_is_rejected() -> Result<()> {
    let targets = six_targets();
    let full_map =
        ClusterMap::build(3, targets.clone(), BTreeMap::new()).expect("valid six-target map");

    // Different length: five-target cached map for six-target inventory.
    let shorter = ClusterMap::build(3, targets[..5].to_vec(), BTreeMap::new())
        .expect("valid five-target map");
    let mut config = SlabConfig::new(targets.clone());
    config.cluster_map = Some(shorter);
    assert!(matches!(
        fabric_with(config),
        Err(Error::InvalidArgument(_))
    ));

    // Equal-length inventory with a duplicate replica omitting another cached member.
    let mut duplicate_missing = targets.clone();
    duplicate_missing[5] = targets[0].clone();
    let mut config = SlabConfig::new(duplicate_missing);
    config.cluster_map = Some(full_map.clone());
    assert!(matches!(
        fabric_with(config),
        Err(Error::InvalidArgument(_))
    ));

    // Equal-length inventory with a distinct foreign replica.
    let mut distinct_foreign = targets.clone();
    distinct_foreign[5] = make_target(7, "rack-7");
    let mut config = SlabConfig::new(distinct_foreign);
    config.cluster_map = Some(full_map.clone());
    assert!(matches!(
        fabric_with(config),
        Err(Error::InvalidArgument(_))
    ));

    // Equal-length inventory with a node mismatch for an existing replica.
    let mut node_mismatch = targets.clone();
    node_mismatch[5].node = "other-node".to_string();
    let mut config = SlabConfig::new(node_mismatch);
    config.cluster_map = Some(full_map.clone());
    assert!(matches!(
        fabric_with(config),
        Err(Error::InvalidArgument(_))
    ));

    // Reordered valid membership is accepted.
    let mut reordered = targets;
    reordered.reverse();
    let mut config = SlabConfig::new(reordered);
    config.cluster_map = Some(full_map);
    let (_fabric, _transport) = fabric_with(config)?;
    Ok(())
}
