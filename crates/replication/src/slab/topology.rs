//! Adaptive topology erasure profile selector and Primary `Shard-0` affinity placement.
#![forbid(unsafe_code)]

use super::format::SlabErasureProfile;
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabLocation, SlabShardLocation},
};
use model::{ChunkId, Error, Result};
use placement::{ClusterMap, PlacementPolicy, replication::ReplicaTarget};
use std::{collections::BTreeSet, sync::Arc};

/// Resolved placement and adaptive erasure profile for a slab segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabPlacementPlan {
    pub profile: SlabErasureProfile,
    pub write_quorum: usize,
    pub location: Arc<SlabLocation>,
    pub targets: Vec<ReplicaTarget>,
}

/// Select the adaptive `SlabErasureProfile` from cluster node health:
/// - `N == 1`: `Single` (`1x` local slab, `q = 1`)
/// - `N == 2`: `RS(1, 1)` mirror (`q = 2`)
/// - `N == 3`: `RS(2, 1)` (`1.5x` disk), auto-degrading to `RS(1, 1)` (`q = 2/2`)
///   when only `2/3` nodes are healthy during rolling restarts
/// - `N == 4..=5`: `RS(2, 1)`
/// - `N == 6..=9`: `RS(4, 2)`
/// - `N == 10..=15`: `RS(8, 2)`
/// - `N >= 16`: `LRC(12, 2, 2)`
pub const fn select_erasure_profile(
    total_nodes: usize,
    healthy_nodes: usize,
) -> Option<SlabErasureProfile> {
    match healthy_nodes {
        0 => None,
        1 => Some(SlabErasureProfile::Single),
        2 => Some(SlabErasureProfile::RS_1_1),
        3..=5 => {
            let _ = total_nodes;
            Some(SlabErasureProfile::RS_2_1)
        }
        6..=9 => Some(SlabErasureProfile::RS_4_2),
        10..=15 => Some(SlabErasureProfile::RS_8_2),
        _ => Some(SlabErasureProfile::LRC_12_2_2),
    }
}

/// Plan a slab segment's shard placement, pinning systematic `Shard 0` deterministically
/// to the partition Primary replica (`PrimaryAffinity` or explicit `primary_hint`) and
/// selecting remaining shards via `ClusterMap` across disjoint failure domains.
pub fn plan_slab_placement(
    slab_id: SlabId,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
) -> Result<SlabPlacementPlan> {
    if targets.is_empty() {
        return Err(Error::InvalidArgument(
            "SlabFabric requires at least one placement target".into(),
        ));
    }

    let mut healthy_nodes = BTreeSet::new();
    let mut all_nodes = BTreeSet::new();
    let mut healthy_targets = Vec::new();
    for target in targets {
        all_nodes.insert(target.node.as_str());
        if !target.unhealthy && !target.draining {
            healthy_nodes.insert(target.node.as_str());
            healthy_targets.push(target);
        }
    }
    if healthy_targets.is_empty() {
        return Err(Error::ResourceExhausted(
            "no healthy targets available for slab placement".into(),
        ));
    }
    // Fail closed (`SF-35`): multi-node fault-tolerant clusters never downgrade below quorum to Single.
    if fault_tolerance > 0 && all_nodes.len() >= 2 && healthy_nodes.len() <= fault_tolerance {
        return Err(Error::ResourceExhausted(
            format!(
                "healthy slab nodes ({}) <= fault_tolerance ({}); failing closed to prevent Single downgrade",
                healthy_nodes.len(),
                fault_tolerance
            )
            .into(),
        ));
    }

    let profile = select_erasure_profile(all_nodes.len(), healthy_nodes.len())
        .ok_or_else(|| Error::ResourceExhausted("zero healthy nodes for slab placement".into()))?;
    let total_shards = profile.total_shards();
    let write_quorum = profile.write_quorum(fault_tolerance);

    // Deterministically pick systematic Shard 0 (PrimaryAffinity).
    let shard_0 = pick_primary_shard_0(&healthy_targets, primary_hint)?;
    let mut chosen: Vec<ReplicaTarget> = Vec::with_capacity(total_shards);
    chosen.push(shard_0.clone());

    if total_shards > 1 {
        let mut exclude = BTreeSet::new();
        exclude.insert(shard_0.replica);
        let mut used_nodes = BTreeSet::new();
        used_nodes.insert(shard_0.node.clone());

        let owned_map;
        let map = match cluster_map {
            Some(existing) => existing,
            None => {
                owned_map = ClusterMap::build(1, targets.to_vec(), Default::default())?;
                &owned_map
            }
        };

        let key = slab_placement_key(slab_id);
        let policy = PlacementPolicy::default();
        let remaining_needed = total_shards - 1;
        let indices = map.select_target_indices(
            key,
            remaining_needed,
            super::format::SLAB_STRIPE_ALIGN_BYTES as u64,
            &policy,
            &exclude,
        )?;
        for idx in indices {
            if chosen.len() == total_shards {
                break;
            }
            let cand_id = map.targets()[idx].replica;
            let Some(&cand) = healthy_targets.iter().find(|t| t.replica == cand_id) else {
                continue;
            };
            if used_nodes.contains(&cand.node) {
                continue;
            }
            used_nodes.insert(cand.node.clone());
            chosen.push(cand.clone());
        }

        if chosen.len() < total_shards {
            // Deterministic fallback across remaining healthy node-disjoint targets.
            for cand in healthy_targets {
                if chosen.len() == total_shards {
                    break;
                }
                if !used_nodes.contains(&cand.node) {
                    used_nodes.insert(cand.node.clone());
                    chosen.push(cand.clone());
                }
            }
        }
        if chosen.len() < total_shards {
            return Err(Error::ResourceExhausted(
                format!(
                    "insufficient disjoint healthy nodes ({}) for {remaining_needed} additional shards",
                    used_nodes.len()
                )
                .into(),
            ));
        }
    }

    let shards = chosen
        .iter()
        .enumerate()
        .map(|(idx, target)| SlabShardLocation {
            shard_index: idx as u8,
            replica_id: target.replica.0,
            node_id: target.node.clone(),
        })
        .collect();
    let location = Arc::new(SlabLocation {
        slab_id,
        primary_shard_0_node: chosen[0].node.clone(),
        primary_shard_0_replica: chosen[0].replica.0,
        shards,
    });
    Ok(SlabPlacementPlan {
        profile,
        write_quorum,
        location,
        targets: chosen,
    })
}

fn pick_primary_shard_0<'a>(
    healthy: &[&'a ReplicaTarget],
    primary_hint: Option<ReplicaId>,
) -> Result<&'a ReplicaTarget> {
    if let Some(hint) = primary_hint
        && let Some(&target) = healthy.iter().find(|t| t.replica == hint)
    {
        return Ok(target);
    }
    healthy
        .iter()
        .copied()
        .max_by(|a, b| {
            a.primary_affinity
                .cmp(&b.primary_affinity)
                .then_with(|| b.replica.cmp(&a.replica))
        })
        .ok_or_else(|| Error::ResourceExhausted("no healthy primary target for Shard 0".into()))
}

fn slab_placement_key(slab_id: SlabId) -> ChunkId {
    let mut buf = [0u8; 24];
    buf[..16].copy_from_slice(b"gamja/slab/v1/pl");
    buf[16..].copy_from_slice(&slab_id.0.to_be_bytes());
    ChunkId::from_bytes(&buf)
}
