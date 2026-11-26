//! Placement policies, storage media classes, and tier roles.

use crate::valid_id;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Physical storage medium class for tier-aware placement.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum MediaClass {
    Nvme,
    #[default]
    Ssd,
    Hdd,
}

/// Intended workload tier role for a replica target or placement policy.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum TierRole {
    Hot,
    Cold,
    #[default]
    Hybrid,
}

/// Default primary election affinity weight (`0..=100`).
pub fn default_primary_affinity() -> u8 {
    100
}

/// Policy constraints and preferences evaluated during hierarchical placement.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicy {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preferred_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub primary_affinity_min: u8,
    #[serde(default)]
    pub strict_tier: bool,
    #[serde(default)]
    pub target_tier: TierRole,
}

impl PlacementPolicy {
    /// Validate policy bounds and label key/value identifiers.
    pub fn validate(&self) -> Result<()> {
        if self.primary_affinity_min > 100 {
            return Err(Error::InvalidArgument(
                "primary_affinity_min must be within 0..=100",
            ));
        }
        for (key, value) in &self.required_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy required_labels entry",
                ));
            }
        }
        for (key, value) in &self.preferred_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy preferred_labels entry",
                ));
            }
        }
        Ok(())
    }
}

#[inline]
pub(crate) fn compute_label_bloom(labels: &BTreeMap<String, String>) -> u64 {
    let mut bloom = 0u64;
    for (k, v) in labels {
        let h1 = crate::rank::hash64_bytes(0x4c42_4c31, k.as_bytes());
        let h2 = crate::rank::hash64_bytes(h1, v.as_bytes());
        bloom |= (1u64 << (h1 & 63)) | (1u64 << ((h2 >> 6) & 63));
    }
    bloom
}

#[inline]
pub(crate) fn matches_required_labels(
    target: &crate::replication::ReplicaTarget,
    policy: &PlacementPolicy,
) -> bool {
    policy
        .required_labels
        .iter()
        .all(|(k, v)| target.labels.get(k) == Some(v))
}

#[inline]
pub(crate) fn count_preferred_matches(
    target: &crate::replication::ReplicaTarget,
    policy: &PlacementPolicy,
) -> usize {
    if policy.preferred_labels.is_empty() || target.labels.is_empty() {
        return 0;
    }
    policy
        .preferred_labels
        .iter()
        .filter(|(k, v)| target.labels.get(*k) == Some(*v))
        .count()
}

#[inline]
pub(crate) const fn tier_bit(media: MediaClass, role: TierRole) -> u16 {
    let r = match role {
        TierRole::Hot => 0,
        TierRole::Hybrid => 1,
        TierRole::Cold => 2,
    };
    let m = match media {
        MediaClass::Nvme => 0,
        MediaClass::Ssd => 1,
        MediaClass::Hdd => 2,
    };
    1u16 << (r * 3 + m)
}

#[inline]
pub(crate) const fn tier_priority_rank(
    media: MediaClass,
    role: TierRole,
    target_tier: TierRole,
) -> u8 {
    match target_tier {
        TierRole::Hybrid => 0,
        TierRole::Hot => {
            let rr = match role {
                TierRole::Hot => 0,
                TierRole::Hybrid => 3,
                TierRole::Cold => 6,
            };
            let mr = match media {
                MediaClass::Nvme => 0,
                MediaClass::Ssd => 1,
                MediaClass::Hdd => 2,
            };
            rr + mr
        }
        TierRole::Cold => {
            let rr = match role {
                TierRole::Cold => 0,
                TierRole::Hybrid => 3,
                TierRole::Hot => 6,
            };
            let mr = match media {
                MediaClass::Hdd => 0,
                MediaClass::Ssd => 1,
                MediaClass::Nvme => 2,
            };
            rr + mr
        }
    }
}

pub(crate) fn build_tier_passes(
    policy: &PlacementPolicy,
    root_tier_mask: u16,
) -> ([u16; 9], usize) {
    let mut passes = [0u16; 9];
    let mut len = 0usize;
    if root_tier_mask == 0 {
        return (passes, 0);
    }
    let ordered: &[u16] = match policy.target_tier {
        TierRole::Hybrid => &[root_tier_mask],
        TierRole::Hot if policy.strict_tier => &[
            tier_bit(MediaClass::Nvme, TierRole::Hot),
            tier_bit(MediaClass::Ssd, TierRole::Hot),
            tier_bit(MediaClass::Hdd, TierRole::Hot),
        ],
        TierRole::Hot => &[
            tier_bit(MediaClass::Nvme, TierRole::Hot),
            tier_bit(MediaClass::Ssd, TierRole::Hot),
            tier_bit(MediaClass::Hdd, TierRole::Hot),
            tier_bit(MediaClass::Nvme, TierRole::Hybrid),
            tier_bit(MediaClass::Ssd, TierRole::Hybrid),
            tier_bit(MediaClass::Hdd, TierRole::Hybrid),
            tier_bit(MediaClass::Nvme, TierRole::Cold),
            tier_bit(MediaClass::Ssd, TierRole::Cold),
            tier_bit(MediaClass::Hdd, TierRole::Cold),
        ],
        TierRole::Cold if policy.strict_tier => &[
            tier_bit(MediaClass::Hdd, TierRole::Cold),
            tier_bit(MediaClass::Ssd, TierRole::Cold),
            tier_bit(MediaClass::Nvme, TierRole::Cold),
        ],
        TierRole::Cold => &[
            tier_bit(MediaClass::Hdd, TierRole::Cold),
            tier_bit(MediaClass::Ssd, TierRole::Cold),
            tier_bit(MediaClass::Nvme, TierRole::Cold),
            tier_bit(MediaClass::Hdd, TierRole::Hybrid),
            tier_bit(MediaClass::Ssd, TierRole::Hybrid),
            tier_bit(MediaClass::Nvme, TierRole::Hybrid),
            tier_bit(MediaClass::Hdd, TierRole::Hot),
            tier_bit(MediaClass::Ssd, TierRole::Hot),
            tier_bit(MediaClass::Nvme, TierRole::Hot),
        ],
    };
    for &mask in ordered {
        if (mask & root_tier_mask) != 0 {
            passes[len] = mask;
            len += 1;
        }
    }
    (passes, len)
}

pub(crate) struct SmallSet<T: Copy + PartialEq, const CAP: usize> {
    buf: [T; CAP],
    len: usize,
    overflow: Vec<T>,
}

impl<T: Copy + PartialEq, const CAP: usize> SmallSet<T, CAP> {
    pub(crate) fn new(zero: T) -> Self {
        Self {
            buf: [zero; CAP],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn contains(&self, val: &T) -> bool {
        self.buf[..self.len].contains(val) || self.overflow.contains(val)
    }

    #[inline]
    pub(crate) fn insert(&mut self, val: T) {
        if !self.contains(&val) {
            if self.len < CAP {
                self.buf[self.len] = val;
                self.len += 1;
            } else {
                self.overflow.push(val);
            }
        }
    }
}

pub(crate) struct SmallCounters {
    buf: [(u32, u16); 4],
    len: usize,
    overflow: Vec<(u32, u16)>,
}

impl SmallCounters {
    pub(crate) fn new() -> Self {
        Self {
            buf: [(0, 0); 4],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn bump(&mut self, id: u32) {
        for e in self.buf[..self.len]
            .iter_mut()
            .chain(self.overflow.iter_mut())
        {
            if e.0 == id {
                e.1 = e.1.saturating_add(1);
                return;
            }
        }
        if self.len < 4 {
            self.buf[self.len] = (id, 1);
            self.len += 1;
        } else {
            self.overflow.push((id, 1));
        }
    }

    #[inline]
    pub(crate) fn load(&self, id: u32) -> usize {
        self.buf[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .find_map(|&(eid, c)| (eid == id).then_some(usize::from(c)))
            .unwrap_or(0)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0 && self.overflow.is_empty()
    }

    #[inline]
    pub(crate) fn min_load(&self, total_domains: usize) -> usize {
        if self.len + self.overflow.len() < total_domains {
            return 0;
        }
        self.buf[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .map(|&(_, c)| usize::from(c))
            .min()
            .unwrap_or(0)
    }
}

pub(crate) struct SelectionState {
    pub(crate) excluded: SmallSet<u32, 4>,
    pub(crate) nodes: SmallSet<u32, 4>,
    pub(crate) devices: SmallSet<u32, 8>,
    pub(crate) zones: SmallCounters,
    pub(crate) racks: SmallCounters,
}

impl SelectionState {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            excluded: SmallSet::new(0),
            nodes: SmallSet::new(0),
            devices: SmallSet::new(0),
            zones: SmallCounters::new(),
            racks: SmallCounters::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hierarchy::ClusterMap;
    use crate::replication::{ReplicaTarget, plan_quorum_group_with_policy};
    use contracts::replication::{ReplicaGroupId, ReplicaId};
    use model::ChunkId;
    use std::collections::BTreeSet;
    use std::time::Instant;

    fn rep(id: u32) -> ReplicaId {
        let mut b = [0u8; 16];
        b[12..16].copy_from_slice(&(id + 1).to_be_bytes());
        ReplicaId(b)
    }

    fn grp(id: u32) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[12..16].copy_from_slice(&(id + 1).to_be_bytes());
        ReplicaGroupId(b)
    }

    fn pool_hex(id: u32) -> String {
        format!("{:032x}", u128::from(id) + 1)
    }

    fn make_cluster(
        zones: usize,
        racks_per_zone: usize,
        nodes_per_rack: usize,
    ) -> Vec<ReplicaTarget> {
        let total = zones * racks_per_zone * nodes_per_rack;
        let mut out = Vec::with_capacity(total);
        let mut id = 0u32;
        for z in 0..zones {
            for r in 0..racks_per_zone {
                for n in 0..nodes_per_rack {
                    out.push(ReplicaTarget {
                        replica: rep(id),
                        pool: pool_hex(id),
                        node: format!("node-z{z}-r{r}-n{n}"),
                        zone: Some(format!("zone-{z}")),
                        rack: Some(format!("rack-z{z}-{r}")),
                        backing_devices: vec![format!("nvme-{id}")],
                        capacity_bytes: 100 << 30,
                        unavailable_bytes: 0,
                        weight: 1,
                        media_class: MediaClass::Nvme,
                        tier_role: TierRole::Hot,
                        labels: BTreeMap::new(),
                        primary_affinity: 100,
                        draining: false,
                        unhealthy: false,
                    });
                    id += 1;
                }
            }
        }
        out
    }

    fn bench_select(map: &ClusterMap, count: usize, iters: usize) -> f64 {
        let policy = PlacementPolicy::default();
        let excl = BTreeSet::new();
        let keys: Vec<ChunkId> = (0..iters as u32)
            .map(|i| ChunkId::from_bytes(&i.to_le_bytes()))
            .collect();
        let mut out = Vec::with_capacity(count);
        for key in keys.iter().take(64) {
            map.select_target_indices_into(*key, count, 1 << 20, &policy, &excl, &mut out)
                .unwrap();
            std::hint::black_box(&out);
        }
        let start = Instant::now();
        for key in &keys {
            map.select_target_indices_into(*key, count, 1 << 20, &policy, &excl, &mut out)
                .unwrap();
            std::hint::black_box(&out);
        }
        start.elapsed().as_nanos() as f64 / iters as f64
    }

    #[test]
    fn ten_thousand_node_lookup_latency_and_log_n_scaling() -> Result<()> {
        let map_100 = ClusterMap::build(1, make_cluster(10, 2, 5), BTreeMap::new())?;
        let map_1000 = ClusterMap::build(1, make_cluster(10, 10, 10), BTreeMap::new())?;
        let map_10000 = ClusterMap::build(1, make_cluster(10, 20, 50), BTreeMap::new())?;
        assert_eq!(map_10000.targets().len(), 10_000);

        let ns_100_r1 = bench_select(&map_100, 1, 2_000);
        let ns_1000_r1 = bench_select(&map_1000, 1, 2_000);
        let ns_10000_r1 = bench_select(&map_10000, 1, 2_000);
        let ns_100 = bench_select(&map_100, 3, 2_000);
        let ns_1000 = bench_select(&map_1000, 3, 2_000);
        let ns_10000 = bench_select(&map_10000, 3, 2_000);

        // Also verify full QuorumPlan construction on 10,000 nodes across 3 distinct zones & racks.
        let policy = PlacementPolicy::default();
        let q_start = Instant::now();
        for i in 0..1_000u32 {
            let plan = map_10000.plan_quorum(grp(i), 3, 1 << 20, &policy)?;
            assert_eq!(plan.members.len(), 3);
            let zones: BTreeSet<_> = plan.members.iter().map(|m| m.zone.as_deref()).collect();
            let racks: BTreeSet<_> = plan.members.iter().map(|m| m.rack.as_deref()).collect();
            assert_eq!(zones.len(), 3);
            assert_eq!(racks.len(), 3);
        }
        let quorum_ns_10000 = q_start.elapsed().as_nanos() as f64 / 1_000.0;

        println!(
            "O(log N) scaling r=1: N=100 -> {ns_100_r1:.1}ns, N=1000 -> {ns_1000_r1:.1}ns, N=10000 -> {ns_10000_r1:.1}ns"
        );
        println!(
            "O(log N) scaling r=3: N=100 -> {ns_100:.1}ns, N=1000 -> {ns_1000:.1}ns, N=10000 -> {ns_10000:.1}ns; plan_quorum N=10000 -> {quorum_ns_10000:.1}ns"
        );

        assert!(
            ns_10000 <= ns_100 * 4.0 + 200.0,
            "expected O(log N) scaling: ns_100={ns_100:.1}, ns_10000={ns_10000:.1}"
        );
        if !cfg!(debug_assertions) {
            assert!(
                ns_10000_r1 < 500.0 && ns_10000 < 500.0,
                "release 10,000-node placement decision exceeded 500ns: r1={ns_10000_r1:.1}ns r3={ns_10000:.1}ns"
            );
        }
        Ok(())
    }

    #[test]
    fn minimal_churn_near_one_over_n_on_node_add_and_remove() -> Result<()> {
        for (zones, racks, nodes) in [(10usize, 2usize, 5usize), (10, 20, 5)] {
            let base_n = zones * racks * nodes;
            let base_targets = make_cluster(zones, racks, nodes);
            let mut add_targets = base_targets.clone();
            let extra_id = base_n as u32;
            add_targets.push(ReplicaTarget {
                replica: rep(extra_id),
                pool: pool_hex(extra_id),
                node: format!("node-z0-r0-n{nodes}"),
                zone: Some("zone-0".into()),
                rack: Some("rack-z0-0".into()),
                backing_devices: vec![format!("nvme-{extra_id}")],
                capacity_bytes: 100 << 30,
                unavailable_bytes: 0,
                weight: 1,
                media_class: MediaClass::Nvme,
                tier_role: TierRole::Hot,
                labels: BTreeMap::new(),
                primary_affinity: 100,
                draining: false,
                unhealthy: false,
            });
            let mut rem_targets = base_targets.clone();
            rem_targets.pop();

            let map_base = ClusterMap::build(1, base_targets, BTreeMap::new())?;
            let map_add = ClusterMap::build(2, add_targets, BTreeMap::new())?;
            let map_rem = ClusterMap::build(3, rem_targets, BTreeMap::new())?;

            let policy = PlacementPolicy::default();
            let excl = BTreeSet::new();
            let groups = 2_000usize;
            let mut moved_add_r1 = 0usize;
            let mut moved_rem_r1 = 0usize;
            let mut moved_add_r3_slots = 0usize;

            for g in 0..groups as u32 {
                let key = ChunkId::from_bytes(&g.to_le_bytes());
                let b1 = map_base.select_target_indices(key, 1, 1024, &policy, &excl)?;
                let a1 = map_add.select_target_indices(key, 1, 1024, &policy, &excl)?;
                let r1 = map_rem.select_target_indices(key, 1, 1024, &policy, &excl)?;
                if map_base.targets()[b1[0]].replica != map_add.targets()[a1[0]].replica {
                    moved_add_r1 += 1;
                }
                if map_base.targets()[b1[0]].replica != map_rem.targets()[r1[0]].replica {
                    moved_rem_r1 += 1;
                }

                let b3 = map_base.select_target_indices(key, 3, 1024, &policy, &excl)?;
                let a3 = map_add.select_target_indices(key, 3, 1024, &policy, &excl)?;
                for slot in 0..3 {
                    if map_base.targets()[b3[slot]].replica != map_add.targets()[a3[slot]].replica {
                        moved_add_r3_slots += 1;
                    }
                }
            }

            let add_ratio = moved_add_r1 as f64 / groups as f64;
            let rem_ratio = moved_rem_r1 as f64 / groups as f64;
            let r3_slot_ratio = moved_add_r3_slots as f64 / (groups * 3) as f64;
            let bound = 3.0 / base_n as f64;
            println!(
                "Churn N={base_n}: add_r1={add_ratio:.4}, rem_r1={rem_ratio:.4}, add_r3_slot={r3_slot_ratio:.4} (bound < {bound:.4})"
            );
            assert!(add_ratio < bound, "add_ratio {add_ratio:.4} >= {bound:.4}");
            assert!(rem_ratio < bound, "rem_ratio {rem_ratio:.4} >= {bound:.4}");
            assert!(
                r3_slot_ratio < bound,
                "r3_slot_ratio {r3_slot_ratio:.4} >= {bound:.4}"
            );
        }
        Ok(())
    }

    #[test]
    fn tier_labels_affinity_and_overrides_enforced() -> Result<()> {
        let mut t_nvme = ReplicaTarget {
            replica: rep(0),
            pool: pool_hex(0),
            node: "n0".into(),
            zone: Some("z0".into()),
            rack: Some("r0".into()),
            backing_devices: vec!["d0".into()],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: BTreeMap::from([("tier".into(), "fast".into()), ("az".into(), "a".into())]),
            primary_affinity: 0, // should be avoided as primary!
            draining: false,
            unhealthy: false,
        };
        let mut t_ssd = t_nvme.clone();
        t_ssd.replica = rep(1);
        t_ssd.pool = pool_hex(1);
        t_ssd.node = "n1".into();
        t_ssd.zone = Some("z1".into());
        t_ssd.rack = Some("r1".into());
        t_ssd.backing_devices = vec!["d1".into()];
        t_ssd.media_class = MediaClass::Ssd;
        t_ssd.tier_role = TierRole::Hybrid;
        t_ssd.labels = BTreeMap::from([("tier".into(), "fast".into()), ("az".into(), "b".into())]);
        t_ssd.primary_affinity = 80;

        let mut t_hdd = t_nvme.clone();
        t_hdd.replica = rep(2);
        t_hdd.pool = pool_hex(2);
        t_hdd.node = "n2".into();
        t_hdd.zone = Some("z2".into());
        t_hdd.rack = Some("r2".into());
        t_hdd.backing_devices = vec!["d2".into()];
        t_hdd.media_class = MediaClass::Hdd;
        t_hdd.tier_role = TierRole::Cold;
        t_hdd.labels = BTreeMap::from([("az".into(), "c".into())]);
        t_hdd.primary_affinity = 100;

        t_nvme.primary_affinity = 0;
        let targets = vec![t_nvme.clone(), t_ssd.clone(), t_hdd.clone()];

        // Hot non-strict places 1 on Hot/Nvme (and falls back cleanly to Hybrid/Ssd, Cold/Hdd)
        // while avoiding primary_affinity == 0!
        let hot_policy = PlacementPolicy {
            target_tier: TierRole::Hot,
            strict_tier: false,
            ..Default::default()
        };
        let plan_hot = plan_quorum_group_with_policy(grp(1), 3, 1024, &targets, &hot_policy)?;
        assert_eq!(plan_hot.members[0].replica, rep(0)); // Hot+Nvme picked first
        assert_eq!(plan_hot.members[1].replica, rep(1)); // Hybrid+Ssd second
        assert_eq!(plan_hot.members[2].replica, rep(2)); // Cold+Hdd fallback third
        assert_ne!(plan_hot.primary, rep(0)); // primary_affinity == 0 avoided!
        assert_eq!(plan_hot.primary, rep(2)); // highest affinity (100 > 80)

        // Cold policy picks Cold+Hdd first, Hybrid+Ssd second, Hot+Nvme third.
        let cold_policy = PlacementPolicy {
            target_tier: TierRole::Cold,
            strict_tier: false,
            ..Default::default()
        };
        let plan_cold = plan_quorum_group_with_policy(grp(1), 3, 1024, &targets, &cold_policy)?;
        assert_eq!(plan_cold.members[0].replica, rep(2));
        assert_eq!(plan_cold.members[1].replica, rep(1));
        assert_eq!(plan_cold.members[2].replica, rep(0));

        // strict_tier = true with Hot fails closed when needing 3 Hot nodes (only 1 exists).
        let strict_hot = PlacementPolicy {
            target_tier: TierRole::Hot,
            strict_tier: true,
            ..Default::default()
        };
        assert!(matches!(
            plan_quorum_group_with_policy(grp(1), 3, 1024, &targets, &strict_hot),
            Err(Error::ResourceExhausted(_))
        ));

        // required_labels filters strictly; preferred_labels prefers matching nodes.
        let req_policy = PlacementPolicy {
            required_labels: BTreeMap::from([("tier".into(), "fast".into())]),
            ..Default::default()
        };
        let plan_req = plan_quorum_group_with_policy(grp(2), 2, 1024, &targets, &req_policy)?;
        assert!(
            plan_req
                .members
                .iter()
                .all(|m| m.labels.get("tier") == Some(&"fast".to_owned()))
        );
        assert!(matches!(
            plan_quorum_group_with_policy(grp(2), 3, 1024, &targets, &req_policy),
            Err(Error::ResourceExhausted(_))
        ));

        let pref_policy = PlacementPolicy {
            preferred_labels: BTreeMap::from([("tier".into(), "fast".into())]),
            ..Default::default()
        };
        let plan_pref = plan_quorum_group_with_policy(grp(3), 2, 1024, &targets, &pref_policy)?;
        assert!(
            plan_pref
                .members
                .iter()
                .all(|m| m.labels.get("tier") == Some(&"fast".to_owned()))
        );

        // ClusterMap overrides honor explicit replica list.
        let overrides = BTreeMap::from([(grp(9), vec![rep(2), rep(1), rep(0)])]);
        let map = ClusterMap::build(7, targets, overrides)?;
        let ov_plan = map.plan_quorum(grp(9), 3, 1024, &PlacementPolicy::default())?;
        assert_eq!(
            ov_plan
                .members
                .iter()
                .map(|m| m.replica)
                .collect::<Vec<_>>(),
            vec![rep(2), rep(1), rep(0)]
        );
        assert_eq!(ov_plan.primary, rep(2));

        // Hot (Nvme > Ssd > Hdd) vs Cold (Hdd > Ssd > Nvme) within the same TierRole & fallback
        // plus shared backing_devices and all-zero primary_affinity fallback on a 4-node cluster.
        let make_media_node =
            |id: u32, zone: &str, rack: &str, media: MediaClass, role: TierRole, dev: &str| {
                ReplicaTarget {
                    replica: rep(id),
                    pool: pool_hex(id),
                    node: format!("mnode-{id}"),
                    zone: Some(zone.into()),
                    rack: Some(rack.into()),
                    backing_devices: vec![dev.into()],
                    capacity_bytes: 100 << 30,
                    unavailable_bytes: 0,
                    weight: 1,
                    media_class: media,
                    tier_role: role,
                    labels: BTreeMap::new(),
                    primary_affinity: 0,
                    draining: false,
                    unhealthy: false,
                }
            };
        let media_targets = vec![
            make_media_node(10, "z0", "r0", MediaClass::Nvme, TierRole::Hot, "dev-nvme"),
            make_media_node(11, "z1", "r1", MediaClass::Ssd, TierRole::Hot, "dev-ssd"),
            make_media_node(12, "z2", "r2", MediaClass::Hdd, TierRole::Hot, "dev-shared"),
            make_media_node(
                13,
                "z3",
                "r3",
                MediaClass::Hdd,
                TierRole::Cold,
                "dev-shared",
            ),
        ];
        let hot_1 = plan_quorum_group_with_policy(
            grp(10),
            2,
            1024,
            &media_targets,
            &PlacementPolicy {
                target_tier: TierRole::Hot,
                ..Default::default()
            },
        )?;
        assert_eq!(hot_1.members[0].media_class, MediaClass::Nvme);
        assert_eq!(hot_1.members[1].media_class, MediaClass::Ssd);
        assert_eq!(hot_1.primary, hot_1.members[0].replica);

        let cold_2 = plan_quorum_group_with_policy(
            grp(11),
            3,
            1024,
            &media_targets,
            &PlacementPolicy {
                target_tier: TierRole::Cold,
                ..Default::default()
            },
        )?;
        assert_eq!(cold_2.members[0].replica, rep(13));
        assert_eq!(cold_2.members[1].replica, rep(11));
        assert_eq!(cold_2.members[2].replica, rep(10));
        Ok(())
    }
}
