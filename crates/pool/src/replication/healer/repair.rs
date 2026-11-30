//! Stripe replacement planning, erasure reconstruction, and verified destination push.

use super::{
    super::ErasureReader,
    ClusterSnapshot,
    probe::{HealBuffer, StripeProbe},
};
use contracts::replication::{
    BrakeReason, ReplicaId, ShardKey, ShardMeta, ShardPlacement, StripeManifest, StripeState,
};
use model::{Error, Result};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use std::collections::{BTreeMap, BTreeSet};
use volume::Store;

pub(super) struct SweepContext<'a> {
    pub(super) cluster: &'a ClusterSnapshot,
    pub(super) target_by_replica: BTreeMap<ReplicaId, &'a ReplicaTarget>,
    pub(super) reader: ErasureReader<'a>,
    pub(super) cluster_map: Option<ClusterMap>,
    pub(super) placement_policy: PlacementPolicy,
    pub(super) now_ms: u64,
}

pub(super) struct HealAssignment {
    pub(super) shard_idx: u8,
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) was_corrupt: bool,
}

pub(super) struct PushedStripe {
    pub(super) updated_manifest: StripeManifest,
    pub(super) repaired_shards: u64,
    pub(super) corrupt_healed: u64,
    pub(super) repaired_bytes: u64,
}

pub(super) fn plan_assignments(
    ctx: &mut SweepContext<'_>,
    manifest: &StripeManifest,
    probe: &StripeProbe,
    eligible_missing: &[u8],
) -> Result<std::result::Result<Vec<HealAssignment>, BrakeReason>> {
    let mut assignments = Vec::new();
    let mut need_relocation = Vec::new();

    for &idx in &probe.corrupt_online {
        let placement = &manifest.shards[usize::from(idx)];
        let online_healthy = ctx
            .target_by_replica
            .get(&placement.replica)
            .is_some_and(|t| !t.unhealthy && !t.draining)
            && ctx.cluster.stores.contains_key(&placement.replica);
        if online_healthy {
            assignments.push(HealAssignment {
                shard_idx: idx,
                replica: placement.replica,
                node: placement.node.clone(),
                was_corrupt: true,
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
        .map(|&idx| manifest.shards[usize::from(idx)].replica)
        .collect();
    let cached_map = get_or_build_cluster_map(&mut ctx.cluster_map, &ctx.cluster.targets)?;
    match cached_map.plan_replacement(manifest, &need_relocation, &ctx.placement_policy, &exclude) {
        Ok(planned) => {
            if planned
                .iter()
                .any(|p| !ctx.cluster.stores.contains_key(&p.target.replica))
            {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for p in planned {
                assignments.push(HealAssignment {
                    shard_idx: p.shard_index,
                    replica: p.target.replica,
                    node: p.target.node,
                    was_corrupt: probe.corrupt_online.contains(&p.shard_index),
                });
            }
            Ok(Ok(assignments))
        }
        Err(Error::ResourceExhausted(_)) => {
            // If zero disjoint spare nodes exist, allow in-place rebuild ONLY if every
            // target is currently healthy, non-draining, and online — preserving node disjointness.
            let all_online_inplace = need_relocation.iter().all(|&idx| {
                let placement = &manifest.shards[usize::from(idx)];
                ctx.target_by_replica
                    .get(&placement.replica)
                    .is_some_and(|t| !t.unhealthy && !t.draining)
                    && ctx.cluster.stores.contains_key(&placement.replica)
                    && probe.not_found_online.contains(&idx)
            });
            if !all_online_inplace {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for idx in need_relocation {
                let placement = &manifest.shards[usize::from(idx)];
                assignments.push(HealAssignment {
                    shard_idx: idx,
                    replica: placement.replica,
                    node: placement.node.clone(),
                    was_corrupt: probe.corrupt_online.contains(&idx),
                });
            }
            Ok(Ok(assignments))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn reconstruct_and_push(
    store: &Store,
    ctx: &SweepContext<'_>,
    manifest: &StripeManifest,
    probe: &StripeProbe,
    assignments: &[HealAssignment],
) -> Result<Option<PushedStripe>> {
    let next_epoch = manifest
        .manifest_epoch
        .checked_add(1)
        .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
    let mut updated_manifest = manifest.clone();
    updated_manifest.manifest_epoch = next_epoch;
    updated_manifest.state = StripeState::Sealed;

    let excluded_bad: BTreeSet<u8> = probe
        .corrupt_online
        .iter()
        .chain(probe.missing_or_unreachable.iter())
        .copied()
        .collect();

    let mut repaired_shards = 0u64;
    let mut corrupt_healed = 0u64;
    let mut repaired_bytes = 0u64;

    for assignment in assignments {
        let Some(dst_store) = ctx.cluster.stores.get(&assignment.replica) else {
            return Ok(None);
        };
        let mut buf = HealBuffer::new(store, manifest.shard_bytes)?;
        if ctx
            .reader
            .read_shard_repaired_excluding(manifest, assignment.shard_idx, &excluded_bad, &mut buf)
            .is_err()
        {
            return Ok(None);
        }
        let expected_digest = manifest.shards[usize::from(assignment.shard_idx)].digest;
        let meta = ShardMeta {
            key: ShardKey {
                segment: manifest.segment,
                shard_index: assignment.shard_idx,
            },
            len: manifest.shard_bytes,
            digest: expected_digest,
            manifest_epoch: next_epoch,
        };
        let mut reader_view = buf.into_reader()?;
        if dst_store.put_shard(meta, &mut reader_view).is_err() {
            return Ok(None);
        }
        // Confirm durability and BLAKE3 integrity on the destination before updating Tier 1.
        match dst_store.head_shard(meta.key, true) {
            Ok(verified)
                if verified.len == meta.len
                    && verified.digest == meta.digest
                    && verified.manifest_epoch == meta.manifest_epoch => {}
            _ => return Ok(None),
        }
        updated_manifest.shards[usize::from(assignment.shard_idx)] = ShardPlacement {
            shard_index: assignment.shard_idx,
            replica: assignment.replica,
            node: assignment.node.clone(),
            digest: expected_digest,
        };
        repaired_shards += 1;
        if assignment.was_corrupt {
            corrupt_healed += 1;
        }
        repaired_bytes = repaired_bytes.saturating_add(manifest.shard_bytes);
    }

    if repaired_shards == 0 {
        return Ok(None);
    }
    Ok(Some(PushedStripe {
        updated_manifest,
        repaired_shards,
        corrupt_healed,
        repaired_bytes,
    }))
}

fn get_or_build_cluster_map<'a>(
    cached: &'a mut Option<ClusterMap>,
    targets: &[ReplicaTarget],
) -> Result<&'a ClusterMap> {
    if cached.is_none() {
        *cached = Some(ClusterMap::build(1, targets.to_vec(), BTreeMap::new())?);
    }
    cached
        .as_ref()
        .ok_or_else(|| Error::OutcomeUnknown("cluster map cache missing after build".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::{ErasureScheme, ReplicaGroupId, SegmentId, ShardDigest};
    use placement::{
        MediaClass, TierRole, default_primary_affinity, replication::plan_shard_replacement,
    };
    use std::sync::Arc;

    fn id_replica(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn id_group(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn id_segment(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
        ReplicaTarget {
            replica: id_replica(idx),
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(rack.to_owned()),
            backing_devices: vec![format!("nvme-{idx:02}")],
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

    fn make_manifest(seg: u8, targets: &[ReplicaTarget], epoch: u64) -> Result<StripeManifest> {
        let scheme = ErasureScheme::RS_2_1;
        let segment_bytes = 64 * 1024;
        let shard_bytes = scheme.shard_bytes_for(segment_bytes)?;
        let digest = ShardDigest::from_bytes(b"healer-test-shard");
        let shards = targets[..scheme.total_shards()]
            .iter()
            .enumerate()
            .map(|(idx, target)| ShardPlacement {
                shard_index: idx as u8,
                replica: target.replica,
                node: target.node.clone(),
                digest,
            })
            .collect();
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: id_segment(seg),
            group: id_group(1),
            manifest_epoch: epoch,
            scheme,
            segment_bytes,
            shard_bytes,
            segment_digest: ShardDigest::from_bytes(b"healer-test-segment"),
            shards,
            state: StripeState::Sealed,
            hot_local_released: false,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    #[test]
    fn lazy_cluster_map_reuses_tree_and_matches_plan_shard_replacement() -> Result<()> {
        let mut targets: Vec<ReplicaTarget> = (1..=6u8)
            .map(|idx| make_target(idx, &format!("rack-{idx}")))
            .collect();
        targets[0].unhealthy = true;

        let mut cached: Option<ClusterMap> = None;
        let policy = PlacementPolicy::default();

        let first_tree_ptr = {
            let map = get_or_build_cluster_map(&mut cached, &targets)?;
            Arc::clone(map.tree())
        };
        assert!(cached.is_some());

        for seg_idx in 1..=5u8 {
            let manifest = make_manifest(seg_idx, &targets, u64::from(seg_idx))?;
            let missing = [0u8];
            let mut exclude = BTreeSet::new();
            exclude.insert(manifest.shards[0].replica);

            let map = get_or_build_cluster_map(&mut cached, &targets)?;
            assert!(
                Arc::ptr_eq(map.tree(), &first_tree_ptr),
                "ClusterMap tree must be built once and reused across stripes"
            );

            let reused = map.plan_replacement(&manifest, &missing, &policy, &exclude)?;
            let direct = plan_shard_replacement(&manifest, &missing, &targets, &exclude)?;
            assert_eq!(reused, direct);
        }

        let mut empty_cache: Option<ClusterMap> = None;
        let err = get_or_build_cluster_map(&mut empty_cache, &[]);
        assert!(matches!(err, Err(Error::InvalidArgument(_))));
        assert!(empty_cache.is_none());
        Ok(())
    }
}
