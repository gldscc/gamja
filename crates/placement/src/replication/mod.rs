//! Failure-domain-aware Tier 1 Quorum and Tier 2 Erasure stripe placement planning.
//!
//! Guarantees strict host (`node`), `replica`, and physical `backing_devices` disjointness
//! across all selected members, with `O(log N)` hierarchical AnchorHash/CRUSH-tree selection
//! independent of input ordering.

use crate::hierarchy::ClusterMap;
pub use crate::policy::{MediaClass, PlacementPolicy, TierRole, default_primary_affinity};
use crate::{pool_id, rank, valid_id};
use contracts::replication::{
    ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReplicaGroupId, ReplicaId, SegmentId,
    StripeManifest, quorum_size,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Upper bound on candidate storage targets accepted by one replication placement call.
pub const MAX_REPLICATION_TARGETS: usize = 65_536;

/// Maximum JSON inventory size accepted by CLI replication planners (2 MiB).
pub const MAX_REPLICATION_INPUT_BYTES: usize = 2 * 1024 * 1024;

const MAX_BACKING_DEVICES_PER_TARGET: usize = 64;

const fn default_weight() -> u8 {
    1
}

/// Candidate storage replica participating in Tier 1 Quorum or Tier 2 Erasure placement.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaTarget {
    pub replica: ReplicaId,
    /// Backing Pool UUID (32 lowercase hex digits, nonzero).
    pub pool: String,
    /// Host/node failure-domain identifier (strictly disjoint across members).
    pub node: String,
    /// Optional availability-zone failure domain (defaults to `"default"` in the hierarchy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Optional rack/availability-zone failure domain (soft spread -> strict when enough racks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    /// Physical backing device identities (strictly disjoint across members when declared).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_weight")]
    pub weight: u8,
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default)]
    pub tier_role: TierRole,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_primary_affinity")]
    pub primary_affinity: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unhealthy: bool,
}

impl ReplicaTarget {
    pub fn free_bytes(&self) -> u64 {
        self.capacity_bytes.saturating_sub(self.unavailable_bytes)
    }

    pub fn validate(&self) -> Result<()> {
        self.replica.validate()?;
        pool_id(&self.pool)?;
        if !valid_id(&self.node)
            || self.zone.as_deref().is_some_and(|zone| !valid_id(zone))
            || self.rack.as_deref().is_some_and(|rack| !valid_id(rack))
            || self.backing_devices.len() > MAX_BACKING_DEVICES_PER_TARGET
            || self.backing_devices.iter().enumerate().any(|(idx, dev)| {
                !valid_id(dev) || self.backing_devices[..idx].iter().any(|prev| prev == dev)
            })
            || self
                .labels
                .iter()
                .any(|(key, value)| !valid_id(key) || !valid_id(value))
            || self.primary_affinity > 100
            || self.capacity_bytes == 0
            || self.unavailable_bytes > self.capacity_bytes
            || !(1..=rank::MAX_WEIGHT).contains(&self.weight)
        {
            return Err(Error::InvalidArgument(
                "invalid replication placement target".into(),
            ));
        }
        Ok(())
    }
}

/// Planned Tier 1 Quorum group membership.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlan {
    pub group: ReplicaGroupId,
    pub primary: ReplicaId,
    pub quorum_size: usize,
    pub members: Vec<ReplicaTarget>,
}

/// One planned shard inside a Tier 2 erasure stripe.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlannedShard {
    pub shard_index: u8,
    pub target: ReplicaTarget,
}

/// Planned Tier 2 erasure stripe assignment (`0..scheme.total_shards()`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripePlan {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub shard_bytes: u64,
    pub placements: Vec<PlannedShard>,
}

/// JSON request payload for `plan_quorum_bytes` / `control-plane plan-quorum`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumPlanRequest {
    pub group: ReplicaGroupId,
    pub replica_count: usize,
    pub required_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
    #[serde(default)]
    pub policy: PlacementPolicy,
}

/// JSON request payload for `plan_stripe_bytes` / `control-plane plan-stripe`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StripePlanRequest {
    pub segment: SegmentId,
    pub scheme: ErasureScheme,
    pub segment_bytes: u64,
    pub targets: Vec<ReplicaTarget>,
    #[serde(default)]
    pub exclude_replicas: BTreeSet<ReplicaId>,
    #[serde(default)]
    pub policy: PlacementPolicy,
}

impl ClusterMap {
    /// Plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`) against this cached [`ClusterMap`].
    pub fn plan_quorum(
        &self,
        group: ReplicaGroupId,
        replica_count: usize,
        required_bytes: u64,
        policy: &PlacementPolicy,
    ) -> Result<QuorumPlan> {
        group.validate()?;
        policy.validate()?;
        if replica_count == 0 || replica_count > MAX_REPLICAS_PER_GROUP || required_bytes == 0 {
            return Err(Error::InvalidArgument(
                "invalid Tier 1 quorum replica count or capacity requirement".into(),
            ));
        }

        let indices =
            match self.resolve_override_indices(group, replica_count, required_bytes, policy)? {
                Some(override_indices) => override_indices,
                None => self.select_target_indices(
                    quorum_key(group),
                    replica_count,
                    required_bytes,
                    policy,
                    &BTreeSet::new(),
                )?,
            };

        let targets = self.targets();
        let members: Vec<ReplicaTarget> = indices
            .into_iter()
            .map(|idx| targets[idx].clone())
            .collect();
        let primary = select_primary(&members, policy)?;
        Ok(QuorumPlan {
            group,
            primary,
            quorum_size: quorum_size(replica_count),
            members,
        })
    }

    /// Plan a Tier 2 erasure stripe (`RS(k, m)` or `LRC(k, l, r)`) against this cached [`ClusterMap`].
    pub fn plan_stripe(
        &self,
        segment: SegmentId,
        scheme: ErasureScheme,
        shard_bytes: u64,
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<StripePlan> {
        segment.validate()?;
        scheme.validate()?;
        policy.validate()?;
        if shard_bytes == 0 || shard_bytes > MAX_SEGMENT_BYTES {
            return Err(Error::InvalidArgument(
                "erasure stripe shard_bytes must be within 1..=MAX_SEGMENT_BYTES".into(),
            ));
        }

        let indices = self.select_target_indices(
            stripe_key(segment),
            scheme.total_shards(),
            shard_bytes,
            policy,
            exclude_replicas,
        )?;

        let targets = self.targets();
        let placements = indices
            .into_iter()
            .enumerate()
            .map(|(idx, target_idx)| PlannedShard {
                shard_index: idx as u8,
                target: targets[target_idx].clone(),
            })
            .collect();
        Ok(StripePlan {
            segment,
            scheme,
            shard_bytes,
            placements,
        })
    }

    /// Select replacement targets for `missing_indices` in an existing [`StripeManifest`].
    pub fn plan_replacement(
        &self,
        manifest: &StripeManifest,
        missing_indices: &[u8],
        policy: &PlacementPolicy,
        exclude_replicas: &BTreeSet<ReplicaId>,
    ) -> Result<Vec<PlannedShard>> {
        manifest.validate()?;
        policy.validate()?;
        if missing_indices.is_empty() {
            return Err(Error::InvalidArgument(
                "shard replacement requires at least one missing shard index".into(),
            ));
        }
        let total = manifest.scheme.total_shards();
        let mut missing = BTreeSet::new();
        for &idx in missing_indices {
            if usize::from(idx) >= total || !missing.insert(idx) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate missing shard index for replacement".into(),
                ));
            }
        }

        let mut surviving_nodes = Vec::with_capacity(manifest.shards.len());
        let mut surviving_replicas = Vec::with_capacity(manifest.shards.len());
        for placement in &manifest.shards {
            if missing.contains(&placement.shard_index) {
                continue;
            }
            surviving_replicas.push(placement.replica);
            surviving_nodes.push(placement.node.as_str());
        }

        let indices = self.select_replacement_indices(crate::hierarchy::ReplacementRequest {
            key: replacement_key(manifest.segment, manifest.manifest_epoch),
            count: missing.len(),
            required_bytes: manifest.shard_bytes,
            policy,
            exclude_replicas,
            surviving_nodes: &surviving_nodes,
            surviving_replicas: &surviving_replicas,
        })?;

        let targets = self.targets();
        Ok(missing
            .into_iter()
            .zip(indices)
            .map(|(shard_index, target_idx)| PlannedShard {
                shard_index,
                target: targets[target_idx].clone(),
            })
            .collect())
    }
}

/// Deterministically plan a Tier 1 Quorum group (`r >= 1`, `q = r / 2 + 1`) using default policy.
pub fn plan_quorum_group(
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: &[ReplicaTarget],
) -> Result<QuorumPlan> {
    plan_quorum_group_with_policy(
        group,
        replica_count,
        required_bytes,
        targets,
        &PlacementPolicy::default(),
    )
}

/// Deterministically plan a Tier 1 Quorum group under an explicit [`PlacementPolicy`].
pub fn plan_quorum_group_with_policy(
    group: ReplicaGroupId,
    replica_count: usize,
    required_bytes: u64,
    targets: &[ReplicaTarget],
    policy: &PlacementPolicy,
) -> Result<QuorumPlan> {
    let cluster = ClusterMap::build(1, targets.to_vec(), BTreeMap::new())?;
    cluster.plan_quorum(group, replica_count, required_bytes, policy)
}

/// Deterministically plan a Tier 2 erasure stripe (`RS(k, m)` or `LRC(k, l, r)`) using default policy.
pub fn plan_erasure_stripe(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<StripePlan> {
    plan_stripe_with_policy(
        segment,
        scheme,
        shard_bytes,
        targets,
        exclude_replicas,
        &PlacementPolicy::default(),
    )
}

/// Deterministically plan a Tier 2 erasure stripe under an explicit [`PlacementPolicy`].
pub fn plan_stripe_with_policy(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
    policy: &PlacementPolicy,
) -> Result<StripePlan> {
    let cluster = ClusterMap::build(1, targets.to_vec(), BTreeMap::new())?;
    cluster.plan_stripe(segment, scheme, shard_bytes, policy, exclude_replicas)
}

/// Deterministically select replacement targets for `missing_indices` in an existing [`StripeManifest`].
pub fn plan_shard_replacement(
    manifest: &StripeManifest,
    missing_indices: &[u8],
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
) -> Result<Vec<PlannedShard>> {
    plan_shard_replacement_with_policy(
        manifest,
        missing_indices,
        targets,
        exclude_replicas,
        &PlacementPolicy::default(),
    )
}

/// Deterministically select replacement targets under an explicit [`PlacementPolicy`].
pub fn plan_shard_replacement_with_policy(
    manifest: &StripeManifest,
    missing_indices: &[u8],
    targets: &[ReplicaTarget],
    exclude_replicas: &BTreeSet<ReplicaId>,
    policy: &PlacementPolicy,
) -> Result<Vec<PlannedShard>> {
    let cluster = ClusterMap::build(1, targets.to_vec(), BTreeMap::new())?;
    cluster.plan_replacement(manifest, missing_indices, policy, exclude_replicas)
}

pub fn plan_quorum_bytes(bytes: &[u8]) -> Result<QuorumPlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "quorum placement inventory exceeds 2 MiB".into(),
        ));
    }
    let request: QuorumPlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid quorum placement inventory JSON".into()))?;
    plan_quorum_group_with_policy(
        request.group,
        request.replica_count,
        request.required_bytes,
        &request.targets,
        &request.policy,
    )
}

pub fn plan_quorum_file(path: &Path) -> Result<QuorumPlan> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file".into(),
        ));
    }
    let bytes =
        model::fs::read_bounded(path, MAX_REPLICATION_INPUT_BYTES).map_err(|err| match err {
            Error::ResourceExhausted(_) => {
                Error::InvalidArgument("quorum placement inventory exceeds 2 MiB".into())
            }
            other => other,
        })?;
    plan_quorum_bytes(&bytes)
}

pub fn plan_quorum_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_quorum_file(path)?).map_err(Error::backend)
}

pub fn plan_stripe_bytes(bytes: &[u8]) -> Result<StripePlan> {
    if bytes.len() > MAX_REPLICATION_INPUT_BYTES {
        return Err(Error::InvalidArgument(
            "stripe placement inventory exceeds 2 MiB".into(),
        ));
    }
    let request: StripePlanRequest = serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid stripe placement inventory JSON".into()))?;
    let shard_bytes = request.scheme.shard_bytes_for(request.segment_bytes)?;
    plan_stripe_with_policy(
        request.segment,
        request.scheme,
        shard_bytes,
        &request.targets,
        &request.exclude_replicas,
        &request.policy,
    )
}

pub fn plan_stripe_file(path: &Path) -> Result<StripePlan> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "placement inventory must be a regular file".into(),
        ));
    }
    let bytes =
        model::fs::read_bounded(path, MAX_REPLICATION_INPUT_BYTES).map_err(|err| match err {
            Error::ResourceExhausted(_) => {
                Error::InvalidArgument("stripe placement inventory exceeds 2 MiB".into())
            }
            other => other,
        })?;
    plan_stripe_bytes(&bytes)
}

pub fn plan_stripe_json(path: &Path) -> Result<String> {
    serde_json::to_string_pretty(&plan_stripe_file(path)?).map_err(Error::backend)
}

pub(crate) fn validate_targets(targets: &[ReplicaTarget]) -> Result<()> {
    if targets.is_empty() || targets.len() > MAX_REPLICATION_TARGETS {
        return Err(Error::InvalidArgument(
            "invalid replication target inventory bounds".into(),
        ));
    }
    let mut seen_replicas = BTreeSet::new();
    let mut seen_pools = BTreeSet::new();
    for target in targets {
        target.validate()?;
        if !seen_replicas.insert(target.replica) || !seen_pools.insert(target.pool.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate replica or Pool in replication target inventory".into(),
            ));
        }
    }
    Ok(())
}

fn select_primary(members: &[ReplicaTarget], policy: &PlacementPolicy) -> Result<ReplicaId> {
    members
        .iter()
        .enumerate()
        .max_by_key(|(idx, member)| {
            (
                member.primary_affinity > 0,
                member.primary_affinity >= policy.primary_affinity_min,
                member.primary_affinity,
                std::cmp::Reverse(*idx),
            )
        })
        .map(|(_, member)| member.replica)
        .ok_or(Error::InvalidArgument(
            "quorum group must contain at least one member".into(),
        ))
}

pub(crate) fn quorum_key(group: ReplicaGroupId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier1/v1");
    input[19..].copy_from_slice(&group.0);
    ChunkId::from_bytes(&input)
}

fn stripe_key(segment: SegmentId) -> ChunkId {
    let mut input = [0u8; 35];
    input[..19].copy_from_slice(b"gamja/repl/tier2/v1");
    input[19..].copy_from_slice(&segment.0);
    ChunkId::from_bytes(&input)
}

fn replacement_key(segment: SegmentId, manifest_epoch: u64) -> ChunkId {
    let mut input = [0u8; 43];
    input[..19].copy_from_slice(b"gamja/repl/heal1/v1");
    input[19..35].copy_from_slice(&segment.0);
    input[35..].copy_from_slice(&manifest_epoch.to_be_bytes());
    ChunkId::from_bytes(&input)
}

#[cfg(test)]
mod tests;
