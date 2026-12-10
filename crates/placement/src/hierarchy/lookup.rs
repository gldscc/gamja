use super::MAX_TREE_RETRIES;
use super::filter::{ProbeCtx, record_leaf};
use super::tree::HierarchicalTree;
use crate::policy::{
    FailureDomain, PlacementPolicy, SelectionState, build_tier_passes, compute_label_bloom,
    count_preferred_matches, tier_bit, tier_priority_rank,
};
use crate::rank::{hash64_bytes, pick_child, seed_from_chunk, splitmix64};
use crate::replication::ReplicaTarget;
use contracts::replication::ReplicaId;
use model::{ChunkId, Error, Result};
use std::cmp::Reverse;

const PREFERRED_SAMPLE_PROBES: usize = 4;

type FallbackKey = (u8, Reverse<usize>, usize, usize, Reverse<u64>, ReplicaId);

pub(super) struct DisjointSelectRequest<'a> {
    pub(super) key: ChunkId,
    pub(super) count: usize,
    pub(super) required_bytes: u64,
    pub(super) targets: &'a [ReplicaTarget],
    pub(super) policy: &'a PlacementPolicy,
    pub(super) enforce_primary_affinity: bool,
}

struct TreePassRequest<'a> {
    slot_seed: u64,
    tier_passes: &'a [u16],
    ctx: ProbeCtx<'a>,
    max_z: usize,
    max_r: usize,
    sample_preferred: bool,
    salt_offset: u64,
}

impl HierarchicalTree {
    pub(super) fn select_disjoint_indices_into(
        &self,
        req: DisjointSelectRequest<'_>,
        state: &mut SelectionState,
        chosen: &mut Vec<usize>,
    ) -> Result<()> {
        let DisjointSelectRequest {
            key,
            count,
            required_bytes,
            targets,
            policy,
            enforce_primary_affinity,
        } = req;
        if count == 0 {
            return Ok(());
        }
        let req_bloom = if policy.required_labels.is_empty() {
            0
        } else {
            compute_label_bloom(&policy.required_labels)
        };
        let req_zone_idx = match policy.required_zone.as_deref() {
            Some(zone) => match self.zone_name_to_idx.get(zone) {
                Some(&idx) => Some(idx),
                None => {
                    return Err(Error::ResourceExhausted(format!(
                        "insufficient eligible failure domains to place {count} replication members (placed 0)"
                    ).into()));
                }
            },
            None => None,
        };
        let root_meta = match req_zone_idx {
            Some(z_idx) => &self.zones[z_idx].meta,
            None => &self.root_meta,
        };
        let (tier_passes, tier_len) = build_tier_passes(policy, root_meta.tier_mask);
        let root_min_aff = if enforce_primary_affinity {
            policy.primary_affinity_min
        } else {
            0
        };

        if tier_len == 0
            || !root_meta.allows(root_meta.tier_mask, req_bloom, required_bytes, root_min_aff)
        {
            return Err(Error::ResourceExhausted(format!(
                "insufficient eligible failure domains to place {count} replication members (placed 0)"
            ).into()));
        }

        let base_seed = seed_from_chunk(key);
        let has_preferred = !policy.preferred_labels.is_empty();

        for slot in 0..count {
            let min_aff = if slot == 0 && enforce_primary_affinity {
                policy.primary_affinity_min
            } else {
                0
            };
            let slot_seed =
                splitmix64(base_seed ^ (slot as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (max_z, max_r) = match policy.failure_domain {
                Some(FailureDomain::Node | FailureDomain::Device) => (usize::MAX, usize::MAX),
                Some(FailureDomain::Zone | FailureDomain::Rack) | None => {
                    if slot == 0 && state.zones.is_empty() && state.racks.is_empty() {
                        (usize::MAX, usize::MAX)
                    } else {
                        let mz = if req_zone_idx.is_some() {
                            usize::MAX
                        } else {
                            state.zones.min_load(self.total_zones)
                        };
                        let total_racks = match req_zone_idx {
                            Some(z_idx) => self.zones[z_idx].children.len(),
                            None => self.total_racks,
                        };
                        (mz, state.racks.min_load(total_racks))
                    }
                }
            };

            let ctx = ProbeCtx {
                req_bytes: required_bytes,
                req_bloom,
                req_zone_idx,
                min_aff,
                targets,
                policy,
            };
            let relax_zone = policy.failure_domain == Some(FailureDomain::Zone)
                && max_z != usize::MAX
                && max_r != usize::MAX;
            let mut picked = None;
            for (mz, mr, pref, salt) in [
                (max_z, max_r, has_preferred, 1u64),
                (
                    if relax_zone { max_z } else { usize::MAX },
                    usize::MAX,
                    relax_zone && has_preferred,
                    (MAX_TREE_RETRIES as u64) + 1,
                ),
                (
                    usize::MAX,
                    usize::MAX,
                    false,
                    (MAX_TREE_RETRIES as u64) * 2 + 1,
                ),
            ] {
                picked = self.try_tree_passes(
                    TreePassRequest {
                        slot_seed,
                        tier_passes: &tier_passes[..tier_len],
                        ctx,
                        max_z: mz,
                        max_r: mr,
                        sample_preferred: pref,
                        salt_offset: salt,
                    },
                    state,
                );
                if picked.is_some() {
                    break;
                }
            }
            let picked = picked.or_else(|| self.select_fallback_leaf(slot_seed, ctx, state));

            let Some(leaf_idx) = picked else {
                return Err(Error::ResourceExhausted(format!(
                    "insufficient disjoint failure domains to place {count} replication members (placed {})",
                    chosen.len()
                ).into()));
            };
            let leaf = &self.leaves[leaf_idx];
            if slot + 1 < count {
                record_leaf(
                    state,
                    leaf_idx as u32,
                    leaf,
                    &self.leaf_devices[leaf.dev_start as usize
                        ..leaf.dev_start as usize + usize::from(leaf.dev_len)],
                );
            }
            chosen.push(leaf.target_idx as usize);
        }
        Ok(())
    }

    fn try_tree_passes(&self, req: TreePassRequest<'_>, state: &SelectionState) -> Option<usize> {
        let TreePassRequest {
            slot_seed,
            tier_passes,
            ctx,
            max_z,
            max_r,
            sample_preferred,
            salt_offset,
        } = req;
        for &tier_mask in tier_passes {
            let mut best_pref: Option<(usize, usize)> = None;
            for attempt in 0..MAX_TREE_RETRIES {
                let seed = splitmix64(slot_seed ^ ((attempt as u64) + salt_offset));
                let Some(leaf_idx) = self.probe_leaf(seed, tier_mask, ctx, max_z, max_r, state)
                else {
                    continue;
                };
                if !sample_preferred {
                    return Some(leaf_idx);
                }
                let pref = count_preferred_matches(
                    &ctx.targets[self.leaves[leaf_idx].target_idx as usize],
                    ctx.policy,
                );
                if pref == ctx.policy.preferred_labels.len() {
                    return Some(leaf_idx);
                }
                if best_pref.is_none_or(|(bp, _)| pref > bp) {
                    best_pref = Some((pref, leaf_idx));
                }
                if attempt + 1 >= PREFERRED_SAMPLE_PROBES && best_pref.is_some() {
                    break;
                }
            }
            if let Some((_, leaf_idx)) = best_pref {
                return Some(leaf_idx);
            }
        }
        None
    }

    #[inline]
    fn probe_leaf(
        &self,
        seed: u64,
        tier_mask: u16,
        ctx: ProbeCtx<'_>,
        max_z: usize,
        max_r: usize,
        state: &SelectionState,
    ) -> Option<usize> {
        let z_idx = match ctx.req_zone_idx {
            Some(idx) => idx,
            None => pick_child(
                &self.ring_entries,
                &self.zone_ring,
                self.zones.len(),
                0,
                seed,
            )?,
        };
        let zone = &self.zones[z_idx];
        if !zone
            .meta
            .allows(tier_mask, ctx.req_bloom, ctx.req_bytes, ctx.min_aff)
            || state.zones.load(zone.id) > max_z
        {
            return None;
        }

        let seed_r = splitmix64(seed ^ zone.meta.id_hash);
        let r_idx = pick_child(
            &self.ring_entries,
            &zone.meta.ring,
            zone.children.len(),
            zone.children.start as usize,
            seed_r,
        )?;
        let rack = &self.racks[r_idx];
        if !rack
            .meta
            .allows(tier_mask, ctx.req_bloom, ctx.req_bytes, ctx.min_aff)
            || state.racks.load(rack.id) > max_r
        {
            return None;
        }

        let b_idx = if rack.children.len() == 1 {
            rack.children.start as usize
        } else {
            let seed_b = splitmix64(seed_r ^ rack.meta.id_hash);
            let b_idx = if tier_mask == self.root_meta.tier_mask && !rack.meta.ring.is_empty() {
                pick_child(
                    &self.ring_entries,
                    &rack.meta.ring,
                    rack.children.len(),
                    rack.children.start as usize,
                    seed_b,
                )?
            } else {
                let mut best: Option<(u64, usize)> = None;
                for idx in rack.children.start as usize..rack.children.end as usize {
                    let b = &self.buckets[idx];
                    if b.meta
                        .allows(tier_mask, ctx.req_bloom, ctx.req_bytes, ctx.min_aff)
                    {
                        let s = splitmix64(seed_b ^ b.meta.id_hash);
                        if best.is_none_or(|(bs, _)| s > bs) {
                            best = Some((s, idx));
                        }
                    }
                }
                best?.1
            };
            if !self.buckets[b_idx].meta.allows(
                tier_mask,
                ctx.req_bloom,
                ctx.req_bytes,
                ctx.min_aff,
            ) {
                return None;
            }
            b_idx
        };
        let bucket = &self.buckets[b_idx];

        let seed_n = splitmix64(seed_r ^ bucket.meta.id_hash);
        let l_idx = if bucket.id == 1 && !bucket.meta.ring.is_empty() {
            pick_child(
                &self.ring_entries,
                &bucket.meta.ring,
                bucket.children.len(),
                0,
                seed_n,
            )?
        } else {
            let n_idx = pick_child(
                &self.ring_entries,
                &bucket.meta.ring,
                bucket.children.len(),
                bucket.children.start as usize,
                seed_n,
            )?;
            let node = &self.nodes[n_idx];
            if state.nodes.contains(&node.id)
                || (node.children.len() > 1
                    && !node
                        .meta
                        .allows(tier_mask, ctx.req_bloom, ctx.req_bytes, ctx.min_aff))
            {
                return None;
            }
            if node.children.len() == 1 {
                node.children.start as usize
            } else {
                let seed_l = splitmix64(seed_n ^ node.meta.id_hash);
                pick_child(
                    &self.ring_entries,
                    &node.meta.ring,
                    node.children.len(),
                    node.children.start as usize,
                    seed_l,
                )?
            }
        };
        let leaf = &self.leaves[l_idx];
        ((tier_bit(leaf.media_class, leaf.tier_role) & tier_mask) != 0
            && self.leaf_is_eligible(l_idx as u32, leaf, ctx, state))
        .then_some(l_idx)
    }

    fn select_fallback_leaf(
        &self,
        slot_seed: u64,
        ctx: ProbeCtx<'_>,
        state: &SelectionState,
    ) -> Option<usize> {
        let mut best_key: Option<FallbackKey> = None;
        let mut best_idx = None;
        for (l_idx, leaf) in self.leaves.iter().enumerate() {
            if !ctx.policy.allows_tier(leaf.tier_role)
                || !self.leaf_is_eligible(l_idx as u32, leaf, ctx, state)
            {
                continue;
            }
            let target = &ctx.targets[leaf.target_idx as usize];
            let (domain_primary, domain_secondary) = match ctx.policy.failure_domain {
                Some(FailureDomain::Zone) => (
                    state.zones.load(leaf.zone_id),
                    state.racks.load(leaf.rack_id),
                ),
                Some(FailureDomain::Rack) | None => (
                    state.racks.load(leaf.rack_id),
                    state.zones.load(leaf.zone_id),
                ),
                Some(FailureDomain::Node | FailureDomain::Device) => (0, 0),
            };
            let key = (
                tier_priority_rank(
                    leaf.media_class,
                    leaf.tier_role,
                    ctx.policy.target_tier,
                    ctx.policy.preferred_media_class,
                ),
                Reverse(count_preferred_matches(target, ctx.policy)),
                domain_primary,
                domain_secondary,
                Reverse(hash64_bytes(slot_seed, &leaf.replica.0)),
                leaf.replica,
            );
            if best_key.as_ref().is_none_or(|bk| key < *bk) {
                best_key = Some(key);
                best_idx = Some(l_idx);
            }
        }
        best_idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClusterMap, MediaClass, TierRole};
    use contracts::replication::ReplicaGroupId;
    use std::collections::{BTreeMap, BTreeSet};

    const ROLES: [TierRole; 3] = [TierRole::Hot, TierRole::Hybrid, TierRole::Cold];
    const MEDIA: [MediaClass; 3] = [MediaClass::Nvme, MediaClass::Ssd, MediaClass::Hdd];

    fn target(id: u8, role: TierRole, media: MediaClass) -> ReplicaTarget {
        let mut target = ReplicaTarget::local(ReplicaId([id; 16]), &[id; 16], 4096);
        target.node = format!("node-{id}");
        target.tier_role = role;
        target.media_class = media;
        target
    }

    // Invoke the two selectors independently so a successful fallback cannot
    // conceal a failed probe, nor can a successful probe bypass fallback coverage.
    fn pick_paths(
        map: &ClusterMap,
        policy: &PlacementPolicy,
        state: &SelectionState,
    ) -> [Option<usize>; 2] {
        let tree = map.tree();
        let ctx = ProbeCtx {
            req_bytes: 1024,
            req_bloom: 0,
            req_zone_idx: policy
                .required_zone
                .as_deref()
                .and_then(|z| tree.zone_name_to_idx.get(z).copied()),
            min_aff: 0,
            targets: map.targets(),
            policy,
        };
        let (passes, len) = build_tier_passes(policy, tree.root_meta.tier_mask);
        [
            tree.try_tree_passes(
                TreePassRequest {
                    slot_seed: 7,
                    tier_passes: &passes[..len],
                    ctx,
                    max_z: usize::MAX,
                    max_r: usize::MAX,
                    sample_preferred: false,
                    salt_offset: 1,
                },
                state,
            ),
            tree.select_fallback_leaf(7, ctx, state),
        ]
        .map(|leaf| leaf.map(|idx| tree.leaves[idx].target_idx as usize))
    }

    #[test]
    fn tier_eligibility_agrees_across_probe_fallback_and_override() -> Result<()> {
        for requested in ROLES {
            for strict in [false, true] {
                let policy = PlacementPolicy {
                    target_tier: requested,
                    strict_tier: strict,
                    ..Default::default()
                };
                for actual in ROLES {
                    for media in MEDIA {
                        // With one target the probe cannot miss due to sampling,
                        // and the absence of an exact tier is deterministic.
                        let target = target(1, actual, media);
                        let group = ReplicaGroupId([1; 16]);
                        let overrides = BTreeMap::from([(group, vec![target.replica])]);
                        let map = ClusterMap::build(1, vec![target], overrides)?;
                        let eligible = !strict || requested == actual;
                        let expected = eligible.then_some(0);
                        let case = (requested, strict, actual, media);
                        assert_eq!(
                            pick_paths(&map, &policy, &SelectionState::new()),
                            [expected, expected],
                            "{case:?}"
                        );
                        let selected = map.select_target_indices(
                            ChunkId::from_bytes(b"tier-parity"),
                            1,
                            1024,
                            &policy,
                            &BTreeSet::new(),
                        );
                        let overridden = map.resolve_override_indices(group, 1, 1024, &policy);
                        if eligible {
                            assert_eq!(selected?, vec![0], "{case:?}");
                            assert_eq!(overridden?, Some(vec![0]), "{case:?}");
                        } else {
                            assert!(
                                matches!(selected, Err(Error::ResourceExhausted(_))),
                                "{case:?}"
                            );
                            assert!(
                                matches!(overridden, Err(Error::ResourceExhausted(_))),
                                "{case:?}"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn mixed_tier_inventory_keeps_tier_and_media_ordering() -> Result<()> {
        // One zone/rack with a distinct node in each of the nine media/tier
        // buckets makes probes deterministic for single-bit priority passes.
        let mut targets = Vec::new();
        for role in ROLES {
            for media in MEDIA {
                targets.push(target((targets.len() + 1) as u8, role, media));
            }
        }
        let map = ClusterMap::build(1, targets, BTreeMap::new())?;
        let tree = map.tree();
        let cases: [(TierRole, bool, &[usize]); 6] = [
            (TierRole::Hot, false, &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
            (TierRole::Hot, true, &[0, 1, 2]),
            (TierRole::Hybrid, false, &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
            (TierRole::Hybrid, true, &[3, 4, 5]),
            (TierRole::Cold, false, &[8, 7, 6, 5, 4, 3, 2, 1, 0]),
            (TierRole::Cold, true, &[8, 7, 6]),
        ];
        for (role, strict, expected) in cases {
            let policy = PlacementPolicy {
                target_tier: role,
                strict_tier: strict,
                ..Default::default()
            };
            let masks: Vec<_> = expected
                .iter()
                .map(|&idx| {
                    let target = &map.targets()[idx];
                    tier_bit(target.media_class, target.tier_role)
                })
                .collect();
            let (passes, len) = build_tier_passes(&policy, tree.root_meta.tier_mask);
            let mut state = SelectionState::new();
            if role == TierRole::Hybrid {
                // Hybrid deliberately has no media or cross-tier preference.
                let mask = masks.iter().fold(0, |all, bit| all | bit);
                assert_eq!(&passes[..len], &[mask], "{role:?}, {strict}");
                for picked in pick_paths(&map, &policy, &state) {
                    assert!(
                        picked.is_some_and(|idx| expected.contains(&idx)),
                        "{role:?}, {strict}"
                    );
                }
            } else {
                assert_eq!(&passes[..len], masks.as_slice(), "{role:?}, {strict}");
                for &idx in expected {
                    assert_eq!(
                        pick_paths(&map, &policy, &state),
                        [Some(idx), Some(idx)],
                        "{role:?}, {strict}"
                    );
                    let leaf = tree.leaf_index(map.targets()[idx].replica).unwrap();
                    state.excluded.insert(leaf as u32);
                }
                assert_eq!(pick_paths(&map, &policy, &state), [None, None]);
            }
            let selected = map.select_target_indices(
                ChunkId::from_bytes(b"mixed-tiers"),
                expected.len(),
                1024,
                &policy,
                &BTreeSet::new(),
            )?;
            if role == TierRole::Hybrid {
                assert_eq!(
                    selected.into_iter().collect::<BTreeSet<_>>(),
                    expected.iter().copied().collect::<BTreeSet<_>>()
                );
            } else {
                assert_eq!(selected, expected);
            }
            if strict {
                assert!(matches!(
                    map.select_target_indices(
                        ChunkId::from_bytes(b"mixed-tiers"),
                        expected.len() + 1,
                        1024,
                        &policy,
                        &BTreeSet::new()
                    ),
                    Err(Error::ResourceExhausted(_))
                ));
            }
        }
        Ok(())
    }
}
