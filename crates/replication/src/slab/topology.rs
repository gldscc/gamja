//! Adaptive topology erasure profile selector and Primary `Shard-0` affinity placement.
#![forbid(unsafe_code)]

use super::format::{ErasureProfile, SLAB_STRIPE_ALIGN_BYTES};
use contracts::{
    replication::{ErasureScheme, ReplicaId},
    slab::{ShardLoc, SlabId, SlabLoc},
};
use model::{ChunkId, Error, Result};
use placement::{
    ClusterMap, PlacementPolicy, hierarchy::ReplacementRequest, replication::ReplicaTarget,
};
use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

/// Resolved placement and adaptive erasure profile for a slab segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementPlan {
    pub profile: ErasureProfile,
    pub write_quorum: usize,
    pub location: Arc<SlabLoc>,
    pub targets: Vec<ReplicaTarget>,
}

/// Select the adaptive [`ErasureProfile`] from cluster node health:
/// - `N == 1`: `Single` (`1x` local slab, `q = 1`)
/// - `N == 2`: `RS(1, 1)` mirror (`q = 2`)
/// - `N == 3`: `RS(2, 1)` (`1.5x` disk), auto-degrading to `RS(1, 1)` (`q = 2/2`)
///   when only `2/3` nodes are healthy during rolling restarts
/// - `N == 4..=5`: `RS(2, 1)`
/// - `N == 6..=9`: `RS(4, 2)`
/// - `N == 10..=15`: `RS(8, 2)`
/// - `N >= 16`: `LRC(12, 2, 2)`
pub const fn select_profile(total_nodes: usize, healthy_nodes: usize) -> Option<ErasureProfile> {
    match healthy_nodes {
        0 => None,
        1 => Some(ErasureProfile::Single),
        2 => Some(ErasureProfile::RS_1_1),
        3..=5 => {
            let _ = total_nodes;
            Some(ErasureProfile::RS_2_1)
        }
        6..=9 => Some(ErasureProfile::RS_4_2),
        10..=15 => Some(ErasureProfile::RS_8_2),
        _ => Some(ErasureProfile::LRC_12_2_2),
    }
}

/// Parse an explicit manual [`ErasureProfile`] from `PlacementPolicy::preferred_labels["erasure_policy"]`
/// (`"rs_<k>_<m>"` or `"lrc_<k>_<l>_<r>"`), returning `None` for `"auto"` or unset.
pub fn parse_manual_erasure_profile(policy: &PlacementPolicy) -> Option<ErasureProfile> {
    let tag = policy.preferred_labels.get("erasure_policy")?.as_str();
    if tag == "auto" {
        return None;
    }
    if let Some(rest) = tag.strip_prefix("rs_") {
        let (k, m) = rest.split_once('_')?;
        let profile = ErasureProfile::Rs {
            data_shards: k.parse().ok()?,
            parity_shards: m.parse().ok()?,
        };
        if matches!(profile.scheme().map(|s| s.validate()), Some(Ok(()))) {
            return Some(profile);
        }
        return None;
    }
    if let Some(rest) = tag.strip_prefix("lrc_") {
        let mut parts = rest.split('_');
        let k = parts.next()?.parse().ok()?;
        let l = parts.next()?.parse().ok()?;
        let r = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let profile = ErasureProfile::Lrc {
            data_shards: k,
            local_parities: l,
            global_parities: r,
        };
        if matches!(profile.scheme().map(|s| s.validate()), Some(Ok(()))) {
            return Some(profile);
        }
    }
    None
}

/// Plan a slab segment's shard placement under default placement policy.
pub fn plan_placement(
    slab_id: SlabId,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
) -> Result<PlacementPlan> {
    plan_placement_with_policy(
        slab_id,
        targets,
        cluster_map,
        primary_hint,
        fault_tolerance,
        &PlacementPolicy::default(),
    )
}

/// Plan a slab segment's shard placement honoring `PlacementPolicy` (`erasure_policy`,
/// `required_labels`/`zone`, `failure_domain`, and `target_tier`) with deterministic
/// Primary `Shard 0` affinity (`SF-90`).
pub fn plan_placement_with_policy(
    slab_id: SlabId,
    targets: &[ReplicaTarget],
    cluster_map: Option<&ClusterMap>,
    primary_hint: Option<ReplicaId>,
    fault_tolerance: usize,
    policy: &PlacementPolicy,
) -> Result<PlacementPlan> {
    if targets.is_empty() {
        return Err(Error::InvalidArgument(
            "SlabFabric requires at least one placement target".into(),
        ));
    }
    policy.validate()?;

    let mut all_nodes = BTreeSet::new();
    let mut healthy_nodes = BTreeSet::new();
    let mut eligible_nodes = BTreeSet::new();
    let mut eligible_targets = Vec::new();
    for target in targets {
        all_nodes.insert(target.node.as_str());
        if !target.unhealthy && !target.draining {
            healthy_nodes.insert(target.node.as_str());
            if target_matches_policy(target, policy) {
                eligible_nodes.insert(target.node.as_str());
                eligible_targets.push(target);
            }
        }
    }
    if eligible_targets.is_empty() {
        return Err(Error::ResourceExhausted(
            "no healthy policy-eligible targets available for slab placement".into(),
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

    let profile = match parse_manual_erasure_profile(policy) {
        Some(manual) => {
            if eligible_nodes.len() < manual.total_shards() {
                return Err(Error::ResourceExhausted(
                    format!(
                        "manual erasure profile {manual:?} requires {} eligible disjoint nodes, got {}",
                        manual.total_shards(),
                        eligible_nodes.len()
                    )
                    .into(),
                ));
            }
            manual
        }
        None => select_profile(all_nodes.len(), eligible_nodes.len()).ok_or_else(|| {
            Error::ResourceExhausted("zero healthy nodes for slab placement".into())
        })?,
    };
    let total_shards = profile.total_shards();
    let write_quorum = profile.write_quorum(fault_tolerance);

    let shard_0 = pick_primary_shard_0(slab_id, &eligible_targets, primary_hint, policy)?;
    let mut chosen: Vec<ReplicaTarget> = Vec::with_capacity(total_shards);
    chosen.push(shard_0.clone());

    if total_shards > 1 {
        let mut exclude = BTreeSet::new();
        exclude.insert(shard_0.replica);
        let mut used_nodes: HashSet<&str> = HashSet::with_capacity(total_shards);
        used_nodes.insert(shard_0.node.as_str());

        let owned_map;
        let map = match cluster_map {
            Some(existing) if existing.covers_membership(targets) => existing,
            _ => {
                owned_map = ClusterMap::build(1, targets.to_vec(), Default::default())?;
                &owned_map
            }
        };

        let key = slab_placement_key(slab_id);
        let remaining_needed = total_shards - 1;
        let map_policy = policy_for_clustermap(policy);
        let surviving_nodes = [shard_0.node.as_str()];
        let surviving_replicas = [shard_0.replica];
        if let Ok(indices) = map.select_remaining_target_indices(ReplacementRequest {
            key,
            count: remaining_needed,
            required_bytes: SLAB_STRIPE_ALIGN_BYTES as u64,
            policy: &map_policy,
            exclude_replicas: &exclude,
            surviving_nodes: &surviving_nodes,
            surviving_replicas: &surviving_replicas,
        }) {
            for idx in indices {
                if chosen.len() == total_shards {
                    break;
                }
                let cand_id = map.targets()[idx].replica;
                let Some(&cand) = eligible_targets.iter().find(|t| t.replica == cand_id) else {
                    continue;
                };
                if used_nodes.insert(cand.node.as_str()) {
                    chosen.push(cand.clone());
                }
            }
        }

        if chosen.len() < total_shards {
            // Deterministic fallback prioritizing disjoint failure domains (`zone` / `rack` / `node`).
            let failure_domain = policy
                .preferred_labels
                .get("failure_domain")
                .map(String::as_str);
            let mut remaining: Vec<&ReplicaTarget> = eligible_targets
                .iter()
                .copied()
                .filter(|t| !used_nodes.contains(t.node.as_str()))
                .collect();
            remaining.sort_by_key(|t| {
                let same_zone = usize::from(
                    failure_domain == Some("zone")
                        && t.zone.is_some()
                        && chosen.iter().any(|c| c.zone == t.zone),
                );
                let same_rack = usize::from(
                    matches!(failure_domain, Some("zone" | "rack") | None)
                        && t.rack.is_some()
                        && chosen.iter().any(|c| c.rack == t.rack),
                );
                let tier_miss = usize::from(
                    policy.preferred_labels.contains_key("media_class")
                        && t.tier_role != policy.target_tier,
                );
                (same_zone, same_rack, tier_miss, t.replica)
            });
            for cand in remaining {
                if chosen.len() == total_shards {
                    break;
                }
                if used_nodes.insert(cand.node.as_str()) {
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
        .map(|(idx, target)| ShardLoc {
            index: idx as u8,
            replica: target.replica.0,
            node: target.node.clone(),
        })
        .collect();
    let location = Arc::new(SlabLoc {
        slab_id,
        primary_node: chosen[0].node.clone(),
        primary_replica: chosen[0].replica.0,
        shards,
    });
    Ok(PlacementPlan {
        profile,
        write_quorum,
        location,
        targets: chosen,
    })
}

fn target_matches_policy(target: &ReplicaTarget, policy: &PlacementPolicy) -> bool {
    policy.required_labels.iter().all(|(k, v)| {
        if k == "zone" {
            target.zone.as_deref() == Some(v.as_str()) || target.labels.get(k) == Some(v)
        } else {
            target.labels.get(k) == Some(v)
        }
    }) && target.primary_affinity >= policy.primary_affinity_min
        && policy.allows_tier(target.tier_role)
}

fn policy_for_clustermap(policy: &PlacementPolicy) -> PlacementPolicy {
    // Allow targets with `ReplicaTarget.zone` set even when `labels["zone"]` was not mirrored.
    let mut out = policy.clone();
    out.required_labels.remove("zone");
    out
}

fn pick_primary_shard_0<'a>(
    slab_id: SlabId,
    healthy: &[&'a ReplicaTarget],
    primary_hint: Option<ReplicaId>,
    policy: &PlacementPolicy,
) -> Result<&'a ReplicaTarget> {
    let prefer_tier = policy.preferred_labels.contains_key("media_class");
    let best = if let Some(hint) = primary_hint
        && let Some(&target) = healthy.iter().find(|t| t.replica == hint)
    {
        target
    } else {
        healthy
            .iter()
            .copied()
            .max_by(|a, b| {
                let a_tier = usize::from(prefer_tier && a.tier_role == policy.target_tier);
                let b_tier = usize::from(prefer_tier && b.tier_role == policy.target_tier);
                a_tier
                    .cmp(&b_tier)
                    .then_with(|| a.primary_affinity.cmp(&b.primary_affinity))
                    .then_with(|| b.replica.cmp(&a.replica))
            })
            .ok_or_else(|| {
                Error::ResourceExhausted("no healthy primary target for Shard 0".into())
            })?
    };
    let best_tier = prefer_tier && best.tier_role == policy.target_tier;
    let mut node_disks: Vec<&'a ReplicaTarget> = healthy
        .iter()
        .copied()
        .filter(|t| {
            t.node == best.node
                && (!prefer_tier || (t.tier_role == policy.target_tier) == best_tier)
                && t.primary_affinity == best.primary_affinity
        })
        .collect();
    if node_disks.len() <= 1 {
        return Ok(best);
    }
    node_disks.sort_unstable_by_key(|t| t.replica);
    let idx = usize::try_from(slab_id.0 % (node_disks.len() as u64)).unwrap_or(0);
    Ok(node_disks[idx])
}

impl ErasureProfile {
    pub(crate) fn scheme(self) -> Option<ErasureScheme> {
        match self {
            Self::Single => None,
            Self::Rs {
                data_shards,
                parity_shards,
            } => Some(ErasureScheme::Rs {
                data_shards,
                parity_shards,
            }),
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => Some(ErasureScheme::Lrc {
                data_shards,
                local_parities,
                global_parities,
            }),
        }
    }
}

fn slab_placement_key(slab_id: SlabId) -> ChunkId {
    let mut buf = [0u8; 24];
    buf[..16].copy_from_slice(b"gamja/slab/v1/pl");
    buf[16..].copy_from_slice(&slab_id.0.to_be_bytes());
    ChunkId::from_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use placement::TierRole;

    #[test]
    fn strict_tier_eligibility_matches_cluster_placement() -> Result<()> {
        let roles = [TierRole::Hot, TierRole::Hybrid, TierRole::Cold];
        let targets = roles
            .into_iter()
            .enumerate()
            .flat_map(|(idx, role)| {
                (0..2).map(move |disk| {
                    let id = (2 * idx + disk + 1) as u8;
                    let mut target = ReplicaTarget::local(ReplicaId([id; 16]), &[id; 16], 1 << 20);
                    target.node = format!("node-{id}");
                    target.tier_role = role;
                    target
                })
            })
            .collect::<Vec<_>>();
        let map = ClusterMap::build(1, targets.clone(), Default::default())?;
        for role in roles {
            for strict in [false, true] {
                let policy = PlacementPolicy {
                    target_tier: role,
                    strict_tier: strict,
                    ..Default::default()
                };
                let plan =
                    plan_placement_with_policy(SlabId(1), &targets, Some(&map), None, 1, &policy)?;
                let expected = targets
                    .iter()
                    .filter(|target| !strict || target.tier_role == role)
                    .map(|target| target.replica)
                    .collect::<BTreeSet<_>>();
                let actual = plan
                    .targets
                    .iter()
                    .map(|target| target.replica)
                    .collect::<BTreeSet<_>>();
                assert_eq!(actual, expected, "{role:?}, {strict}");
            }
        }
        Ok(())
    }
}
