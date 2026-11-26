//! O(log N) Hierarchical AnchorHash / CRUSH-Tree placement engine (`ClusterMap` + `HierarchicalTree`).
//!
//! Tree levels: `Root -> Zone (zone.unwrap_or("default")) -> Rack (rack.unwrap_or("default"))`
//! `-> Media/Tier bucket (MediaClass, TierRole) -> Node (node) -> Eligible ReplicaTarget leaves`.
//!
//! Each internal level stores a sorted consistent-hash ring (`RingEntry`) indexed via
//! `O(log branching)` binary search (`partition_point`), plus bottom-up subtree capability
//! masks (`tier_mask`, `label_bloom`, `max_free_bytes`, `max_primary_affinity`) for `O(1)` pruning.

use crate::policy::{
    MediaClass, PlacementPolicy, SelectionState, TierRole, build_tier_passes, compute_label_bloom,
    count_preferred_matches, matches_required_labels, tier_bit, tier_priority_rank,
};
use crate::rank::{build_ring, hash64_bytes, pick_child, seed_from_chunk, splitmix64};
use crate::replication::{ReplicaTarget, validate_targets};
use contracts::replication::{MAX_REPLICAS_PER_GROUP, ReplicaGroupId, ReplicaId};
use model::{ChunkId, Error, Result};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::Arc,
};

/// Maximum top-down tree retries per member before deterministic untouched-subtree fallback.
pub const MAX_TREE_RETRIES: usize = 16;

const DEFAULT_DOMAIN: &str = "default";
const LEAF_VNODES_PER_WEIGHT: usize = 8;
const NODE_VNODES_PER_WEIGHT: usize = 2;
const BUCKET_VNODES_PER_WEIGHT: usize = 4;
const RACK_VNODES_PER_WEIGHT: usize = 4;
const ZONE_VNODES_PER_WEIGHT: usize = 8;
const MAX_LEAF_VNODES: usize = 64;
const MAX_NODE_VNODES: usize = 16;
const MAX_RACK_VNODES: usize = 32;
const MAX_SUBTREE_VNODES: usize = 64;
const PREFERRED_SAMPLE_PROBES: usize = 4;

type RingEntry = u64;
type FallbackKey = (u8, Reverse<usize>, usize, usize, Reverse<u64>, ReplicaId);

#[derive(Clone, Debug)]
struct LeafEntry {
    replica: ReplicaId,
    label_bloom: u64,
    free_bytes: u64,
    target_idx: u32,
    zone_id: u32,
    rack_id: u32,
    node_id: u32,
    dev_start: u32,
    dev_len: u16,
    weight: u8,
    media_class: MediaClass,
    tier_role: TierRole,
    primary_affinity: u8,
    eligible_base: bool,
}

#[derive(Clone, Debug)]
struct SubtreeMeta {
    id_hash: u64,
    label_bloom: u64,
    max_free_bytes: u64,
    total_weight: u32,
    tier_mask: u16,
    max_primary_affinity: u8,
    ring: Range<u32>,
}

impl SubtreeMeta {
    fn empty(id_hash: u64) -> Self {
        Self {
            id_hash,
            label_bloom: 0,
            max_free_bytes: 0,
            total_weight: 0,
            tier_mask: 0,
            max_primary_affinity: 0,
            ring: 0..0,
        }
    }

    #[inline]
    fn allows(&self, tier_mask: u16, req_bloom: u64, req_bytes: u64, min_aff: u8) -> bool {
        self.total_weight > 0
            && (self.tier_mask & tier_mask) != 0
            && (self.label_bloom & req_bloom) == req_bloom
            && self.max_free_bytes >= req_bytes
            && self.max_primary_affinity >= min_aff
    }

    #[inline]
    fn absorb(&mut self, child: &Self) {
        if child.total_weight > 0 {
            self.total_weight = self.total_weight.saturating_add(child.total_weight);
            self.tier_mask |= child.tier_mask;
            self.label_bloom |= child.label_bloom;
            self.max_free_bytes = self.max_free_bytes.max(child.max_free_bytes);
            self.max_primary_affinity = self.max_primary_affinity.max(child.max_primary_affinity);
        }
    }
}

#[derive(Clone, Debug)]
struct DomainNode {
    id: u32,
    meta: SubtreeMeta,
    children: Range<u32>,
}

/// Precomputed `O(log N)` hierarchical placement tree built once per [`ClusterMap`] epoch.
#[derive(Clone, Debug)]
pub struct HierarchicalTree {
    zones: Vec<DomainNode>,
    racks: Vec<DomainNode>,
    buckets: Vec<DomainNode>,
    nodes: Vec<DomainNode>,
    leaves: Vec<LeafEntry>,
    leaf_devices: Vec<u32>,
    ring_entries: Vec<RingEntry>,
    zone_ring: Range<u32>,
    root_meta: SubtreeMeta,
    total_zones: usize,
    total_racks: usize,
    replica_to_leaf: Vec<(ReplicaId, u32)>,
    node_to_id: BTreeMap<String, u32>,
}

/// Immutable, epoch-stamped cluster topology snapshot with a cached `Arc<HierarchicalTree>`.
#[derive(Clone, Debug)]
pub struct ClusterMap {
    epoch: u64,
    targets: Vec<ReplicaTarget>,
    overrides: BTreeMap<ReplicaGroupId, Vec<ReplicaId>>,
    tree: Arc<HierarchicalTree>,
}

impl ClusterMap {
    /// Build a canonical [`ClusterMap`] and precompute its `O(log N)` [`HierarchicalTree`].
    pub fn build(
        epoch: u64,
        targets: Vec<ReplicaTarget>,
        overrides: BTreeMap<ReplicaGroupId, Vec<ReplicaId>>,
    ) -> Result<Self> {
        validate_targets(&targets)?;
        for (group, replicas) in &overrides {
            group.validate()?;
            if replicas.is_empty() || replicas.len() > MAX_REPLICAS_PER_GROUP {
                return Err(Error::InvalidArgument(
                    "invalid override replica list length in ClusterMap",
                ));
            }
            let mut seen = BTreeSet::new();
            for replica in replicas {
                replica.validate()?;
                if !seen.insert(*replica) {
                    return Err(Error::InvalidArgument(
                        "duplicate replica in ClusterMap group override",
                    ));
                }
            }
        }
        let tree = Arc::new(HierarchicalTree::build(&targets));
        Ok(Self {
            epoch,
            targets,
            overrides,
            tree,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn targets(&self) -> &[ReplicaTarget] {
        &self.targets
    }

    pub fn overrides(&self) -> &BTreeMap<ReplicaGroupId, Vec<ReplicaId>> {
        &self.overrides
    }

    pub fn tree(&self) -> &Arc<HierarchicalTree> {
        &self.tree
    }

    /// Look up a target by `ReplicaId` in `O(log N)`.
    pub fn target_by_replica(&self, replica: ReplicaId) -> Option<&ReplicaTarget> {
        self.tree
            .target_index(replica)
            .map(|idx| &self.targets[idx])
    }

    /// Select disjoint target indices into a caller-provided buffer (zero heap allocation).
    pub fn select_target_indices_into(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
        out: &mut Vec<usize>,
    ) -> Result<()> {
        policy.validate()?;
        out.clear();
        let mut state = SelectionState::new();
        for &rep in exclude_replicas {
            if let Some(l_idx) = self.tree.leaf_index(rep) {
                state.excluded.insert(l_idx as u32);
            }
        }
        self.tree.select_disjoint_indices_into(
            key,
            count,
            required_bytes,
            &self.targets,
            policy,
            &mut state,
            out,
        )
    }

    /// Select disjoint target indices for a placement key without cloning `ReplicaTarget` strings.
    pub fn select_target_indices(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<Vec<usize>> {
        let mut out = Vec::with_capacity(count);
        self.select_target_indices_into(
            key,
            count,
            required_bytes,
            policy,
            exclude_replicas,
            &mut out,
        )?;
        Ok(out)
    }

    pub(crate) fn resolve_override_indices(
        &self,
        group: ReplicaGroupId,
        replica_count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> Result<Option<Vec<usize>>> {
        let Some(override_replicas) = self.overrides.get(&group) else {
            return Ok(None);
        };
        if override_replicas.len() != replica_count {
            return Err(Error::InvalidArgument(
                "ClusterMap override replica count does not match requested replica_count",
            ));
        }
        let mut indices = Vec::with_capacity(replica_count);
        let mut used_nodes = BTreeSet::new();
        let mut used_devices = BTreeSet::new();
        let mut has_primary_min = policy.primary_affinity_min == 0;

        for &rep in override_replicas {
            let Some(idx) = self.tree.target_index(rep) else {
                return Err(Error::ResourceExhausted(format!(
                    "ClusterMap override replica {rep} is absent from targets"
                )));
            };
            let target = &self.targets[idx];
            if target.draining
                || target.unhealthy
                || target.free_bytes() < required_bytes
                || !matches_required_labels(target, policy)
                || (policy.strict_tier && target.tier_role != policy.target_tier)
                || !used_nodes.insert(target.node.as_str())
                || target
                    .backing_devices
                    .iter()
                    .any(|d| !used_devices.insert(d.as_str()))
            {
                return Err(Error::ResourceExhausted(format!(
                    "ClusterMap override replica {rep} violates health, capacity, policy, or disjointness"
                )));
            }
            has_primary_min |= target.primary_affinity >= policy.primary_affinity_min;
            indices.push(idx);
        }
        if !has_primary_min {
            return Err(Error::ResourceExhausted(
                "ClusterMap override members do not satisfy primary_affinity_min".into(),
            ));
        }
        Ok(Some(indices))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_replacement_indices(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
        surviving_nodes: &[&str],
        surviving_replicas: &[ReplicaId],
    ) -> Result<Vec<usize>> {
        policy.validate()?;
        let mut state = SelectionState::new();
        for &rep in exclude_replicas {
            if let Some(l_idx) = self.tree.leaf_index(rep) {
                state.excluded.insert(l_idx as u32);
            }
        }
        for &node in surviving_nodes {
            if let Some(&node_id) = self.tree.node_to_id.get(node) {
                state.nodes.insert(node_id);
            }
        }
        for &rep in surviving_replicas {
            if let Some(l_idx) = self.tree.leaf_index(rep) {
                state.excluded.insert(l_idx as u32);
                let leaf = &self.tree.leaves[l_idx];
                for &dev_id in &self.tree.leaf_devices
                    [leaf.dev_start as usize..leaf.dev_start as usize + usize::from(leaf.dev_len)]
                {
                    state.devices.insert(dev_id);
                }
                state.zones.bump(leaf.zone_id);
                state.racks.bump(leaf.rack_id);
            }
        }
        let mut out = Vec::with_capacity(count);
        self.tree.select_disjoint_indices_into(
            key,
            count,
            required_bytes,
            &self.targets,
            policy,
            &mut state,
            &mut out,
        )?;
        Ok(out)
    }
}

#[derive(Clone, Copy)]
struct ProbeCtx<'a> {
    req_bytes: u64,
    req_bloom: u64,
    min_aff: u8,
    targets: &'a [ReplicaTarget],
    policy: &'a PlacementPolicy,
}

impl HierarchicalTree {
    fn build(targets: &[ReplicaTarget]) -> Self {
        let mut zone_names = BTreeSet::<&str>::new();
        let mut rack_keys = BTreeSet::<(&str, &str)>::new();
        let mut node_names = BTreeSet::<&str>::new();
        let mut device_names = BTreeSet::<&str>::new();
        type LeafList = Vec<(ReplicaId, u32)>;
        type Grouped<'a> = BTreeMap<
            &'a str,
            BTreeMap<&'a str, BTreeMap<(MediaClass, TierRole), BTreeMap<&'a str, LeafList>>>,
        >;
        let mut grouped: Grouped<'_> = BTreeMap::new();

        for (idx, t) in targets.iter().enumerate() {
            let z = t.zone.as_deref().unwrap_or(DEFAULT_DOMAIN);
            let r = t.rack.as_deref().unwrap_or(DEFAULT_DOMAIN);
            zone_names.insert(z);
            rack_keys.insert((z, r));
            node_names.insert(t.node.as_str());
            for dev in &t.backing_devices {
                device_names.insert(dev.as_str());
            }
            grouped
                .entry(z)
                .or_default()
                .entry(r)
                .or_default()
                .entry((t.media_class, t.tier_role))
                .or_default()
                .entry(t.node.as_str())
                .or_default()
                .push((t.replica, idx as u32));
        }

        let zone_to_id: BTreeMap<_, u32> = zone_names
            .iter()
            .enumerate()
            .map(|(i, &n)| (n, i as u32))
            .collect();
        let rack_to_id: BTreeMap<_, u32> = rack_keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, i as u32))
            .collect();
        let node_to_id: BTreeMap<_, u32> = node_names
            .iter()
            .enumerate()
            .map(|(i, &n)| (n.to_owned(), i as u32))
            .collect();
        let dev_to_id: BTreeMap<_, u32> = device_names
            .iter()
            .enumerate()
            .map(|(i, &n)| (n, i as u32))
            .collect();

        let (total_zones, total_racks) = (zone_names.len(), rack_keys.len());
        let (mut zones, mut racks, mut buckets, mut nodes) = (
            Vec::with_capacity(total_zones),
            Vec::with_capacity(total_racks),
            Vec::new(),
            Vec::new(),
        );
        let (mut leaves, mut leaf_devices, mut ring_entries) =
            (Vec::with_capacity(targets.len()), Vec::new(), Vec::new());
        let mut replica_to_leaf = Vec::with_capacity(targets.len());
        let mut root_meta = SubtreeMeta::empty(0);

        for (zone_name, rack_map) in grouped {
            let zone_id = zone_to_id[zone_name];
            let zone_hash = hash64_bytes(0x5a4f_4e45, zone_name.as_bytes());
            let rack_start = racks.len() as u32;
            let mut zone_meta = SubtreeMeta::empty(zone_hash);

            for (rack_name, bucket_map) in rack_map {
                let rack_id = rack_to_id[&(zone_name, rack_name)];
                let rack_hash = hash64_bytes(zone_hash ^ 0x5241_434b, rack_name.as_bytes());
                let bucket_start = buckets.len() as u32;
                let mut rack_meta = SubtreeMeta::empty(rack_hash);

                for ((media_class, tier_role), node_map) in bucket_map {
                    let tbit = tier_bit(media_class, tier_role);
                    let bucket_hash = splitmix64(
                        rack_hash
                            ^ (((media_class as u64) << 8) | (tier_role as u64))
                                .wrapping_mul(0x9e37_79b9_7f4a_7c15),
                    );
                    let node_start = nodes.len() as u32;
                    let mut bucket_meta = SubtreeMeta::empty(bucket_hash);

                    for (node_name, mut rep_list) in node_map {
                        rep_list.sort_unstable_by_key(|(rep, _)| *rep);
                        let node_id = node_to_id[node_name];
                        let node_hash =
                            hash64_bytes(bucket_hash ^ 0x4e4f_4445, node_name.as_bytes());
                        let leaf_start = leaves.len() as u32;
                        let mut node_meta = SubtreeMeta::empty(node_hash);

                        for (replica, target_idx) in rep_list {
                            let target = &targets[target_idx as usize];
                            let dev_start = leaf_devices.len() as u32;
                            for dev in &target.backing_devices {
                                leaf_devices.push(dev_to_id[dev.as_str()]);
                            }
                            let lbl_bloom = compute_label_bloom(&target.labels);
                            let free_bytes = target.free_bytes();
                            let eligible_base = !target.draining && !target.unhealthy;
                            if eligible_base {
                                node_meta.total_weight = node_meta
                                    .total_weight
                                    .saturating_add(u32::from(target.weight));
                                node_meta.tier_mask |= tbit;
                                node_meta.label_bloom |= lbl_bloom;
                                node_meta.max_free_bytes = node_meta.max_free_bytes.max(free_bytes);
                                node_meta.max_primary_affinity =
                                    node_meta.max_primary_affinity.max(target.primary_affinity);
                            }
                            replica_to_leaf.push((replica, leaves.len() as u32));
                            leaves.push(LeafEntry {
                                replica,
                                label_bloom: lbl_bloom,
                                free_bytes,
                                target_idx,
                                zone_id,
                                rack_id,
                                node_id,
                                dev_start,
                                dev_len: u16::try_from(target.backing_devices.len())
                                    .unwrap_or(u16::MAX),
                                weight: target.weight,
                                media_class,
                                tier_role,
                                primary_affinity: target.primary_affinity,
                                eligible_base,
                            });
                        }

                        let leaf_end = leaves.len() as u32;
                        node_meta.ring = if leaf_end - leaf_start > 1 && node_meta.total_weight > 0
                        {
                            build_ring(&mut ring_entries, leaf_start..leaf_end, |l_idx| {
                                let leaf = &leaves[l_idx as usize];
                                if !leaf.eligible_base {
                                    return (0, 0);
                                }
                                let lh = hash64_bytes(node_hash ^ 0x4c45_4146, &leaf.replica.0);
                                (
                                    lh,
                                    (usize::from(leaf.weight) * LEAF_VNODES_PER_WEIGHT)
                                        .min(MAX_LEAF_VNODES),
                                )
                            })
                        } else {
                            0..0
                        };
                        bucket_meta.absorb(&node_meta);
                        nodes.push(DomainNode {
                            id: node_id,
                            meta: node_meta,
                            children: leaf_start..leaf_end,
                        });
                    }

                    let node_end = nodes.len() as u32;
                    let all_single_leaf =
                        (node_start..node_end).all(|ni| nodes[ni as usize].children.len() == 1);
                    bucket_meta.ring =
                        if node_end - node_start <= 1 || bucket_meta.total_weight == 0 {
                            0..0
                        } else if all_single_leaf {
                            let first_leaf = nodes[node_start as usize].children.start;
                            let last_leaf = nodes[(node_end - 1) as usize].children.end;
                            build_ring(&mut ring_entries, first_leaf..last_leaf, |l_idx| {
                                let m = &nodes[(node_start + (l_idx - first_leaf)) as usize].meta;
                                if m.total_weight == 0 {
                                    return (0, 0);
                                }
                                (
                                    m.id_hash,
                                    ((m.total_weight as usize) * NODE_VNODES_PER_WEIGHT)
                                        .clamp(4, MAX_NODE_VNODES),
                                )
                            })
                        } else {
                            build_domain_ring(
                                &mut ring_entries,
                                &nodes,
                                node_start..node_end,
                                bucket_meta.total_weight,
                                NODE_VNODES_PER_WEIGHT,
                                MAX_NODE_VNODES,
                            )
                        };
                    rack_meta.absorb(&bucket_meta);
                    buckets.push(DomainNode {
                        id: u32::from(all_single_leaf),
                        meta: bucket_meta,
                        children: node_start..node_end,
                    });
                }

                let bucket_end = buckets.len() as u32;
                rack_meta.ring = build_domain_ring(
                    &mut ring_entries,
                    &buckets,
                    bucket_start..bucket_end,
                    rack_meta.total_weight,
                    BUCKET_VNODES_PER_WEIGHT,
                    MAX_SUBTREE_VNODES,
                );
                zone_meta.absorb(&rack_meta);
                racks.push(DomainNode {
                    id: rack_id,
                    meta: rack_meta,
                    children: bucket_start..bucket_end,
                });
            }

            let rack_end = racks.len() as u32;
            zone_meta.ring = build_domain_ring(
                &mut ring_entries,
                &racks,
                rack_start..rack_end,
                zone_meta.total_weight,
                RACK_VNODES_PER_WEIGHT,
                MAX_RACK_VNODES,
            );
            root_meta.absorb(&zone_meta);
            zones.push(DomainNode {
                id: zone_id,
                meta: zone_meta,
                children: rack_start..rack_end,
            });
        }

        let zone_ring = build_domain_ring(
            &mut ring_entries,
            &zones,
            0..zones.len() as u32,
            root_meta.total_weight,
            ZONE_VNODES_PER_WEIGHT,
            MAX_SUBTREE_VNODES,
        );
        replica_to_leaf.sort_unstable_by_key(|(rep, _)| *rep);

        Self {
            zones,
            racks,
            buckets,
            nodes,
            leaves,
            leaf_devices,
            ring_entries,
            zone_ring,
            root_meta,
            total_zones,
            total_racks,
            replica_to_leaf,
            node_to_id,
        }
    }

    #[inline]
    fn leaf_index(&self, replica: ReplicaId) -> Option<usize> {
        self.replica_to_leaf
            .binary_search_by_key(&replica, |(rep, _)| *rep)
            .ok()
            .map(|pos| self.replica_to_leaf[pos].1 as usize)
    }

    #[inline]
    fn target_index(&self, replica: ReplicaId) -> Option<usize> {
        self.leaf_index(replica)
            .map(|idx| self.leaves[idx].target_idx as usize)
    }

    #[allow(clippy::too_many_arguments)]
    fn select_disjoint_indices_into(
        &self,
        key: ChunkId,
        count: usize,
        required_bytes: u64,
        targets: &[ReplicaTarget],
        policy: &PlacementPolicy,
        state: &mut SelectionState,
        chosen: &mut Vec<usize>,
    ) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let req_bloom = if policy.required_labels.is_empty() {
            0
        } else {
            compute_label_bloom(&policy.required_labels)
        };
        let (tier_passes, tier_len) = build_tier_passes(policy, self.root_meta.tier_mask);

        if tier_len == 0
            || !self.root_meta.allows(
                self.root_meta.tier_mask,
                req_bloom,
                required_bytes,
                policy.primary_affinity_min,
            )
        {
            return Err(Error::ResourceExhausted(format!(
                "insufficient eligible failure domains to place {count} replication members (placed 0)"
            )));
        }

        let base_seed = seed_from_chunk(key);
        let has_preferred = !policy.preferred_labels.is_empty();

        for slot in 0..count {
            let min_aff = if slot == 0 {
                policy.primary_affinity_min
            } else {
                0
            };
            let slot_seed =
                splitmix64(base_seed ^ (slot as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (max_z, max_r) = if slot == 0 && state.zones.is_empty() && state.racks.is_empty() {
                (usize::MAX, usize::MAX)
            } else {
                (
                    state.zones.min_load(self.total_zones),
                    state.racks.min_load(self.total_racks),
                )
            };

            let ctx = ProbeCtx {
                req_bytes: required_bytes,
                req_bloom,
                min_aff,
                targets,
                policy,
            };
            let mut picked = None;
            for (mz, mr, pref, salt) in [
                (max_z, max_r, has_preferred, 1u64),
                (usize::MAX, usize::MAX, false, (MAX_TREE_RETRIES as u64) + 1),
            ] {
                picked = self.try_tree_passes(
                    slot_seed,
                    &tier_passes[..tier_len],
                    ctx,
                    mz,
                    mr,
                    pref,
                    state,
                    salt,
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
                )));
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

    #[allow(clippy::too_many_arguments)]
    fn try_tree_passes(
        &self,
        slot_seed: u64,
        tier_passes: &[u16],
        ctx: ProbeCtx<'_>,
        max_z: usize,
        max_r: usize,
        sample_preferred: bool,
        state: &SelectionState,
        salt_offset: u64,
    ) -> Option<usize> {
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
        let z_idx = pick_child(
            &self.ring_entries,
            &self.zone_ring,
            self.zones.len(),
            0,
            seed,
        )?;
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
            if (ctx.policy.strict_tier && leaf.tier_role != ctx.policy.target_tier)
                || !self.leaf_is_eligible(l_idx as u32, leaf, ctx, state)
            {
                continue;
            }
            let target = &ctx.targets[leaf.target_idx as usize];
            let key = (
                tier_priority_rank(leaf.media_class, leaf.tier_role, ctx.policy.target_tier),
                Reverse(count_preferred_matches(target, ctx.policy)),
                state.racks.load(leaf.rack_id),
                state.zones.load(leaf.zone_id),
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

    #[inline]
    fn leaf_is_eligible(
        &self,
        leaf_idx: u32,
        leaf: &LeafEntry,
        ctx: ProbeCtx<'_>,
        state: &SelectionState,
    ) -> bool {
        if !leaf.eligible_base
            || leaf.free_bytes < ctx.req_bytes
            || leaf.primary_affinity < ctx.min_aff
            || (leaf.label_bloom & ctx.req_bloom) != ctx.req_bloom
            || state.nodes.contains(&leaf.node_id)
            || state.excluded.contains(&leaf_idx)
        {
            return false;
        }
        let devs = &self.leaf_devices
            [leaf.dev_start as usize..leaf.dev_start as usize + usize::from(leaf.dev_len)];
        if devs.iter().any(|d| state.devices.contains(d)) {
            return false;
        }
        ctx.policy.required_labels.is_empty()
            || matches_required_labels(&ctx.targets[leaf.target_idx as usize], ctx.policy)
    }
}

#[inline]
fn record_leaf(state: &mut SelectionState, leaf_idx: u32, leaf: &LeafEntry, devices: &[u32]) {
    state.excluded.insert(leaf_idx);
    state.nodes.insert(leaf.node_id);
    for &dev in devices {
        state.devices.insert(dev);
    }
    state.zones.bump(leaf.zone_id);
    state.racks.bump(leaf.rack_id);
}

fn build_domain_ring(
    ring_entries: &mut Vec<RingEntry>,
    domains: &[DomainNode],
    range: Range<u32>,
    parent_weight: u32,
    scale: usize,
    max_v: usize,
) -> Range<u32> {
    if range.end - range.start <= 1 || parent_weight == 0 {
        return 0..0;
    }
    build_ring(ring_entries, range, |idx| {
        let m = &domains[idx as usize].meta;
        if m.total_weight == 0 {
            return (0, 0);
        }
        (
            m.id_hash,
            ((m.total_weight as usize) * scale).clamp(16, max_v),
        )
    })
}
