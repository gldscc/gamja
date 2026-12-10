//! Replacement planning via `ClusterMap::plan_replacement`, EC reconstruction via
//! `SlabFabric::reconstruct_stripe_shards`, and verified shard repair/relocation.

use super::probe::SlabProbe;
use crate::slab::{SlabFabric, StripeRecord};
use contracts::{
    replication::{BrakeReason, ReplicaId},
    slab::{ShardLoc, SlabId, SlabLoc},
};
use model::{ChunkId, Error, Result, crypto::ct_eq};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) struct HealAssignment {
    pub(super) shard_idx: u8,
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) was_corrupt: bool,
    pub(super) in_place_overwrite: bool,
}

pub(super) struct PushedSlab {
    pub(super) new_location: Arc<SlabLoc>,
    pub(super) new_stripes: Vec<Arc<StripeRecord>>,
    pub(super) repaired_shards: u64,
    pub(super) corrupt_healed: u64,
    pub(super) repaired_bytes: u64,
}

pub(super) struct PlanSlabInput<'a> {
    pub(super) targets: &'a [ReplicaTarget],
    pub(super) target_by_replica: &'a BTreeMap<ReplicaId, &'a ReplicaTarget>,
    pub(super) cluster_map: &'a ClusterMap,
    pub(super) policy: &'a PlacementPolicy,
    pub(super) location: &'a SlabLoc,
    pub(super) shard_bytes: u64,
    pub(super) epoch: u64,
    pub(super) probe: &'a SlabProbe,
    pub(super) eligible_missing: &'a [u8],
}

pub(super) fn plan_slab_assignments(
    input: &PlanSlabInput<'_>,
) -> Result<std::result::Result<Vec<HealAssignment>, BrakeReason>> {
    let PlanSlabInput {
        targets,
        target_by_replica,
        cluster_map,
        policy,
        location,
        shard_bytes,
        epoch,
        probe,
        eligible_missing,
    } = *input;
    let mut assignments = Vec::new();
    let mut need_relocation = Vec::new();
    let healthy_online = |rep: ReplicaId| {
        target_by_replica
            .get(&rep)
            .is_some_and(|t| !t.unhealthy && !t.draining)
    };

    for &idx in &probe.corrupt_online {
        let Some(shard) = location.shards.get(usize::from(idx)) else {
            continue;
        };
        let rep = ReplicaId(shard.replica);
        if healthy_online(rep) {
            assignments.push(HealAssignment {
                shard_idx: idx,
                replica: rep,
                node: shard.node.clone(),
                was_corrupt: true,
                in_place_overwrite: true,
            });
        } else {
            need_relocation.push(idx);
        }
    }
    need_relocation.extend_from_slice(eligible_missing);

    if need_relocation.is_empty() {
        return Ok(Ok(assignments));
    }

    let exclude: BTreeSet<ReplicaId> = need_relocation
        .iter()
        .filter_map(|&idx| {
            location
                .shards
                .get(usize::from(idx))
                .map(|s| ReplicaId(s.replica))
        })
        .collect();
    match cluster_map.plan_replacement(
        location,
        shard_bytes.max(1),
        epoch.max(1),
        &need_relocation,
        policy,
        &exclude,
    ) {
        Ok(planned) => {
            let all_known = planned
                .iter()
                .all(|p| targets.iter().any(|t| t.replica == p.target.replica));
            if !all_known {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for p in planned {
                assignments.push(HealAssignment {
                    shard_idx: p.shard_index,
                    replica: p.target.replica,
                    node: p.target.node,
                    was_corrupt: probe.corrupt_online.contains(&p.shard_index),
                    in_place_overwrite: false,
                });
            }
            Ok(Ok(assignments))
        }
        Err(Error::ResourceExhausted(_)) => {
            // If zero disjoint spare nodes exist, allow in-place rebuild ONLY if every
            // missing target is healthy, non-draining, and online (File NotFound).
            let all_online_inplace = need_relocation.iter().all(|&idx| {
                location
                    .shards
                    .get(usize::from(idx))
                    .is_some_and(|s| healthy_online(ReplicaId(s.replica)))
                    && probe.not_found_online.contains(&idx)
            });
            if !all_online_inplace {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for idx in need_relocation {
                let shard = &location.shards[usize::from(idx)];
                assignments.push(HealAssignment {
                    shard_idx: idx,
                    replica: ReplicaId(shard.replica),
                    node: shard.node.clone(),
                    was_corrupt: probe.corrupt_online.contains(&idx),
                    in_place_overwrite: false,
                });
            }
            Ok(Ok(assignments))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn reconstruct_and_push_slab(
    fabric: &SlabFabric,
    slab_id: SlabId,
    stripes: &[Arc<StripeRecord>],
    probe: &SlabProbe,
    assignments: &[HealAssignment],
    mut charge_write_attempt: impl FnMut(u64),
) -> Result<Option<PushedSlab>> {
    let Some(first) = stripes.first().filter(|_| !assignments.is_empty()) else {
        return Ok(None);
    };
    let mut updated_loc = (*first.location).clone();
    for assignment in assignments {
        let idx = usize::from(assignment.shard_idx);
        updated_loc.shards[idx] = ShardLoc {
            index: assignment.shard_idx,
            replica: assignment.replica.0,
            node: assignment.node.clone(),
        };
        if idx == 0 {
            updated_loc.primary_node = assignment.node.clone();
            updated_loc.primary_replica = assignment.replica.0;
        }
    }
    let new_location = Arc::new(updated_loc);

    let skip: Vec<usize> = probe
        .corrupt_online
        .iter()
        .chain(probe.missing_or_unreachable.iter())
        .map(|&idx| usize::from(idx))
        .collect();

    let transport = fabric.transport();
    let epoch = fabric.cas_index().epoch().max(1);
    let mut targets = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        let idx = usize::from(assignment.shard_idx);
        let in_place = assignment.in_place_overwrite
            && stripes
                .iter()
                .all(|s| s.shard_disk_offsets.get(idx).copied().flatten().is_some());
        let segment_header = if in_place {
            None
        } else {
            Some(SlabFabric::encode_segment_header(
                slab_id,
                assignment.shard_idx,
                first.header.profile,
                epoch,
                &new_location,
            )?)
        };
        targets.push((assignment, segment_header));
    }
    let has_append_targets = targets.iter().any(|(_, header)| header.is_some());
    let mut updated_offsets = Vec::with_capacity(stripes.len());
    let mut repaired_bytes = 0u64;

    // The reconstruction window is one stripe. Retain only verified offsets across
    // iterations, and hand them to the publisher only after every target is complete.
    for (stripe_pos, rec) in stripes.iter().enumerate() {
        let Ok(recon) = fabric.reconstruct_stripe_shards(rec, &skip) else {
            return Ok(None);
        };
        let frame = if has_append_targets {
            SlabFabric::encode_stripe_frame(rec)?
        } else {
            Vec::new()
        };
        let mut offsets = rec.shard_disk_offsets.clone();

        for (assignment, segment_header) in &targets {
            let idx = usize::from(assignment.shard_idx);
            let shard_data = &recon.shards[idx];
            let disk_off = if let Some(segment_header) = segment_header {
                // A retry must start a new segment after an incomplete append.
                let header = if stripe_pos == 0 {
                    if transport
                        .delete_shard(assignment.replica, slab_id, assignment.shard_idx)
                        .is_err()
                    {
                        return Ok(None);
                    }
                    segment_header.as_slice()
                } else {
                    &[]
                };
                charge_write_attempt(shard_data.len() as u64);
                let Ok(off) = transport.append_stripe(
                    assignment.replica,
                    slab_id,
                    assignment.shard_idx,
                    header,
                    &frame,
                    shard_data,
                ) else {
                    return Ok(None);
                };
                off
            } else {
                let Some(off) = offsets[idx] else {
                    return Ok(None);
                };
                charge_write_attempt(shard_data.len() as u64);
                if transport
                    .repair_range(
                        assignment.replica,
                        slab_id,
                        assignment.shard_idx,
                        off,
                        shard_data,
                    )
                    .is_err()
                {
                    return Ok(None);
                }
                off
            };

            let Ok(verified) = transport.read_range(
                assignment.replica,
                slab_id,
                assignment.shard_idx,
                disk_off,
                shard_data.len(),
            ) else {
                return Ok(None);
            };
            if verified.len() != shard_data.len()
                || !ct_eq(&ChunkId::from_bytes(&verified).0, &rec.shard_digests[idx].0)
            {
                return Ok(None);
            }
            offsets[idx] = Some(disk_off);
            repaired_bytes = repaired_bytes.saturating_add(shard_data.len() as u64);
        }
        updated_offsets.push(offsets);
    }

    let new_stripes: Vec<Arc<StripeRecord>> = stripes
        .iter()
        .zip(updated_offsets)
        .map(|(old_rec, offsets)| {
            Arc::new(StripeRecord {
                header: old_rec.header,
                location: Arc::clone(&new_location),
                shard_disk_offsets: offsets,
                shard_digests: old_rec.shard_digests.clone(),
            })
        })
        .collect();

    Ok(Some(PushedSlab {
        new_location,
        new_stripes,
        repaired_shards: assignments.len() as u64,
        corrupt_healed: assignments.iter().filter(|a| a.was_corrupt).count() as u64,
        repaired_bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placement_policy_from_record;
    use crate::test_support::make_target;
    use contracts::{controller::PlacementPolicyRecord, slab::ShardLoc};
    use placement::replication::plan_shard_replacement;

    fn make_slab_loc(slab_id: u64, targets: &[ReplicaTarget]) -> SlabLoc {
        SlabLoc {
            slab_id: SlabId(slab_id),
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
        }
    }

    #[test]
    fn slab_cluster_map_reuses_tree_and_matches_plan_shard_replacement() -> Result<()> {
        let mut targets: Vec<_> = (1..=6u8)
            .map(|i| make_target(i, &format!("rack-{i}")))
            .collect();
        targets[0].unhealthy = true;
        let policy = placement_policy_from_record(&PlacementPolicyRecord {
            policy_id: "default".to_owned(),
            ..PlacementPolicyRecord::default()
        })?;
        let map = ClusterMap::build(1, targets.clone(), BTreeMap::new())?;

        for idx in 1..=5u64 {
            let loc = make_slab_loc(idx, &targets);
            let exclude = BTreeSet::from([ReplicaId(loc.shards[0].replica)]);
            assert_eq!(
                map.plan_replacement(&loc, 65_536, idx, &[0], &policy, &exclude)?,
                plan_shard_replacement(&loc, 65_536, idx, &[0], &targets, &exclude)?
            );
        }
        Ok(())
    }
}
