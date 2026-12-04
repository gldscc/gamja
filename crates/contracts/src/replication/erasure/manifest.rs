//! Tier 1 stripe manifest records, placement descriptors, and failure-domain validation.

use super::{ErasureScheme, ShardDigest, ShardKey, ShardMeta};
use crate::replication::{ReplicaGroupId, ReplicaId, SegmentId, valid_domain_id};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Authoritative location and BLAKE3 digest of one shard inside a [`StripeManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardPlacement {
    pub shard_index: u8,
    pub replica: ReplicaId,
    /// Failure-domain host/node identifier; every shard in a stripe must occupy a distinct node.
    pub node: String,
    pub digest: ShardDigest,
}

/// Lifecycle state of a Tier 2 erasure-coded segment stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StripeState {
    /// All shards pushed, BLAKE3-verified, and durably referenced in Tier 1 metadata.
    Sealed,
    /// Self-healer is actively replacing one or more missing/corrupted shards.
    Repairing,
    /// No live references remain; shards are eligible for background deletion.
    Retired,
}

/// Authoritative Tier 1 metadata record describing an erasure-coded Tier 2 segment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StripeManifest {
    pub version: u16,
    pub segment: SegmentId,
    pub group: ReplicaGroupId,
    /// Strictly monotonic CAS version incremented on every self-healer placement update.
    pub manifest_epoch: u64,
    pub scheme: ErasureScheme,
    /// Exact logical byte length of the original immutable segment (`1..=MAX_SEGMENT_BYTES`).
    pub segment_bytes: u64,
    /// Exact padded byte length of each shard (`ceil(segment_bytes / k)`).
    pub shard_bytes: u64,
    /// Whole-segment BLAKE3 digest prior to striping.
    pub segment_digest: ShardDigest,
    /// Ordered shard placements for `shard_index = 0..scheme.total_shards()`.
    pub shards: Vec<ShardPlacement>,
    pub state: StripeState,
    /// True once the hot local replica segment has been marked eligible for reclamation.
    pub hot_local_released: bool,
}

impl StripeManifest {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::InvalidArgument(
                "unsupported stripe manifest version".into(),
            ));
        }
        self.segment.validate()?;
        self.group.validate()?;
        if self.manifest_epoch == 0 {
            return Err(Error::InvalidArgument(
                "stripe manifest epoch must be nonzero".into(),
            ));
        }
        self.scheme.validate()?;
        let expected_shard_bytes = self.scheme.shard_bytes_for(self.segment_bytes)?;
        if self.shard_bytes != expected_shard_bytes {
            return Err(Error::InvalidArgument(
                "stripe manifest shard_bytes disagrees with segment_bytes and scheme".into(),
            ));
        }
        let total = self.scheme.total_shards();
        if self.shards.len() != total {
            return Err(Error::InvalidArgument(
                "stripe manifest shard placement count differs from erasure scheme".into(),
            ));
        }
        let mut seen_replicas = BTreeSet::new();
        let mut seen_nodes = BTreeSet::new();
        for (expected_idx, placement) in self.shards.iter().enumerate() {
            if usize::from(placement.shard_index) != expected_idx {
                return Err(Error::InvalidArgument(
                    "stripe manifest shard indices must be contiguous 0..total_shards".into(),
                ));
            }
            placement.replica.validate()?;
            if !valid_domain_id(&placement.node) {
                return Err(Error::InvalidArgument(
                    "invalid failure-domain node identifier in stripe manifest".into(),
                ));
            }
            if !seen_replicas.insert(placement.replica) {
                return Err(Error::InvalidArgument(
                    "stripe manifest places multiple shards on the same replica".into(),
                ));
            }
            if !seen_nodes.insert(placement.node.as_str()) {
                return Err(Error::InvalidArgument(
                    "stripe manifest places multiple shards on the same failure-domain node".into(),
                ));
            }
        }
        Ok(())
    }

    /// Construct the expected [`ShardMeta`] for `shard_index`.
    pub fn shard_meta(&self, shard_index: u8) -> Result<ShardMeta> {
        let placement = self
            .shards
            .get(usize::from(shard_index))
            .ok_or(Error::InvalidArgument(
                "shard_index out of bounds for manifest".into(),
            ))?;
        Ok(ShardMeta {
            key: ShardKey {
                segment: self.segment,
                shard_index,
            },
            len: self.shard_bytes,
            digest: placement.digest,
            manifest_epoch: self.manifest_epoch,
        })
    }
}
