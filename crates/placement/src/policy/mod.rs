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

impl MediaClass {
    /// Canonical lowercase wire representation (`"nvme"`, `"ssd"`, `"hdd"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::Ssd => "ssd",
            Self::Hdd => "hdd",
        }
    }

    /// Parse a storage media class case-insensitively (`"nvme"`, `"ssd"`, `"hdd"`).
    ///
    /// Fails closed on unknown or empty values.
    pub fn parse_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("nvme") {
            Ok(Self::Nvme)
        } else if value.eq_ignore_ascii_case("ssd") {
            Ok(Self::Ssd)
        } else if value.eq_ignore_ascii_case("hdd") {
            Ok(Self::Hdd)
        } else {
            Err(Error::InvalidArgument(
                format!("unknown media_class `{value}` (expected nvme, ssd, or hdd)").into(),
            ))
        }
    }
}

impl std::str::FromStr for MediaClass {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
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

impl TierRole {
    /// Canonical lowercase wire representation (`"hot"`, `"hybrid"`, `"cold"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Hybrid => "hybrid",
            Self::Cold => "cold",
        }
    }

    /// Parse a storage tier role case-insensitively (`"hot"`, `"hybrid"`, `"cold"`).
    ///
    /// Fails closed on unknown or empty values.
    pub fn parse_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("hot") {
            Ok(Self::Hot)
        } else if value.eq_ignore_ascii_case("hybrid") {
            Ok(Self::Hybrid)
        } else if value.eq_ignore_ascii_case("cold") {
            Ok(Self::Cold)
        } else {
            Err(Error::InvalidArgument(
                format!("unknown tier_role `{value}` (expected hot, hybrid, or cold)").into(),
            ))
        }
    }
}

impl std::str::FromStr for TierRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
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
                "primary_affinity_min must be within 0..=100".into(),
            ));
        }
        for (key, value) in &self.required_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy required_labels entry".into(),
                ));
            }
        }
        for (key, value) in &self.preferred_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy preferred_labels entry".into(),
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
mod tests;
