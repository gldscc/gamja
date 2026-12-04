use super::tree::{HierarchicalTree, LeafEntry};
use crate::policy::{PlacementPolicy, SelectionState, matches_required_labels};
use crate::replication::ReplicaTarget;
use contracts::replication::ReplicaId;
use model::{Error, Result};
use std::{collections::BTreeSet, ops::Range};

#[derive(Clone, Debug)]
pub(super) struct SubtreeMeta {
    pub(super) id_hash: u64,
    pub(super) label_bloom: u64,
    pub(super) max_free_bytes: u64,
    pub(super) total_weight: u32,
    pub(super) tier_mask: u16,
    pub(super) max_primary_affinity: u8,
    pub(super) ring: Range<u32>,
}

impl SubtreeMeta {
    pub(super) fn empty(id_hash: u64) -> Self {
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
    pub(super) fn allows(
        &self,
        tier_mask: u16,
        req_bloom: u64,
        req_bytes: u64,
        min_aff: u8,
    ) -> bool {
        self.total_weight > 0
            && (self.tier_mask & tier_mask) != 0
            && (self.label_bloom & req_bloom) == req_bloom
            && self.max_free_bytes >= req_bytes
            && self.max_primary_affinity >= min_aff
    }

    #[inline]
    pub(super) fn absorb(&mut self, child: &Self) {
        if child.total_weight > 0 {
            self.total_weight = self.total_weight.saturating_add(child.total_weight);
            self.tier_mask |= child.tier_mask;
            self.label_bloom |= child.label_bloom;
            self.max_free_bytes = self.max_free_bytes.max(child.max_free_bytes);
            self.max_primary_affinity = self.max_primary_affinity.max(child.max_primary_affinity);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProbeCtx<'a> {
    pub(super) req_bytes: u64,
    pub(super) req_bloom: u64,
    pub(super) min_aff: u8,
    pub(super) targets: &'a [ReplicaTarget],
    pub(super) policy: &'a PlacementPolicy,
}

impl HierarchicalTree {
    #[inline]
    pub(super) fn leaf_is_eligible(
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
pub(super) fn record_leaf(
    state: &mut SelectionState,
    leaf_idx: u32,
    leaf: &LeafEntry,
    devices: &[u32],
) {
    state.excluded.insert(leaf_idx);
    state.nodes.insert(leaf.node_id);
    for &dev in devices {
        state.devices.insert(dev);
    }
    state.zones.bump(leaf.zone_id);
    state.racks.bump(leaf.rack_id);
}

pub(super) fn validate_override_member<'a>(
    target: &'a ReplicaTarget,
    replica: ReplicaId,
    required_bytes: u64,
    policy: &PlacementPolicy,
    used_nodes: &mut BTreeSet<&'a str>,
    used_devices: &mut BTreeSet<&'a str>,
) -> Result<()> {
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
            "ClusterMap override replica {replica} violates health, capacity, policy, or disjointness"
        ).into()));
    }
    Ok(())
}
