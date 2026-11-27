use super::filter::SubtreeMeta;
use crate::policy::{MediaClass, TierRole, compute_label_bloom, tier_bit};
use crate::rank::{build_ring, hash64_bytes, splitmix64};
use crate::replication::ReplicaTarget;
use contracts::replication::ReplicaId;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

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

pub(super) type RingEntry = u64;

#[derive(Clone, Debug)]
pub(super) struct LeafEntry {
    pub(super) replica: ReplicaId,
    pub(super) label_bloom: u64,
    pub(super) free_bytes: u64,
    pub(super) target_idx: u32,
    pub(super) zone_id: u32,
    pub(super) rack_id: u32,
    pub(super) node_id: u32,
    pub(super) dev_start: u32,
    pub(super) dev_len: u16,
    pub(super) weight: u8,
    pub(super) media_class: MediaClass,
    pub(super) tier_role: TierRole,
    pub(super) primary_affinity: u8,
    pub(super) eligible_base: bool,
}

#[derive(Clone, Debug)]
pub(super) struct DomainNode {
    pub(super) id: u32,
    pub(super) meta: SubtreeMeta,
    pub(super) children: Range<u32>,
}

/// Precomputed `O(log N)` hierarchical placement tree built once per [`super::ClusterMap`] epoch.
#[derive(Clone, Debug)]
pub struct HierarchicalTree {
    pub(super) zones: Vec<DomainNode>,
    pub(super) racks: Vec<DomainNode>,
    pub(super) buckets: Vec<DomainNode>,
    pub(super) nodes: Vec<DomainNode>,
    pub(super) leaves: Vec<LeafEntry>,
    pub(super) leaf_devices: Vec<u32>,
    pub(super) ring_entries: Vec<RingEntry>,
    pub(super) zone_ring: Range<u32>,
    pub(super) root_meta: SubtreeMeta,
    pub(super) total_zones: usize,
    pub(super) total_racks: usize,
    replica_to_leaf: Vec<(ReplicaId, u32)>,
    pub(super) node_to_id: BTreeMap<String, u32>,
}

impl HierarchicalTree {
    pub(super) fn build(targets: &[ReplicaTarget]) -> Self {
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
    pub(super) fn leaf_index(&self, replica: ReplicaId) -> Option<usize> {
        self.replica_to_leaf
            .binary_search_by_key(&replica, |(rep, _)| *rep)
            .ok()
            .map(|pos| self.replica_to_leaf[pos].1 as usize)
    }

    #[inline]
    pub(super) fn target_index(&self, replica: ReplicaId) -> Option<usize> {
        self.leaf_index(replica)
            .map(|idx| self.leaves[idx].target_idx as usize)
    }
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
