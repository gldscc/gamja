//! Replacement shard planning for healing and rebalancing degraded erasure stripes.

use super::{PlacementPolicy, PlannedShard, ReplicaTarget, replacement_key};
use crate::hierarchy::ClusterMap;
use contracts::replication::{ReplicaId, StripeManifest};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

impl ClusterMap {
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
