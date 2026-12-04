//! Content-addressed Tier 2 shard keys, BLAKE3 digests, metadata, and `ShardStore` port.

use crate::replication::{MAX_SEGMENT_BYTES, MAX_SHARDS_PER_STRIPE, ReplicaId, SegmentId};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{
    fmt,
    io::{Read, Write},
    str::FromStr,
};

/// Content-addressed key of one shard belonging to a sealed segment stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardKey {
    pub segment: SegmentId,
    pub shard_index: u8,
}

impl ShardKey {
    pub fn validate(self) -> Result<()> {
        self.segment.validate()?;
        if usize::from(self.shard_index) >= MAX_SHARDS_PER_STRIPE {
            return Err(Error::InvalidArgument(
                "shard_index exceeds MAX_SHARDS_PER_STRIPE".into(),
            ));
        }
        Ok(())
    }
}

/// BLAKE3 digest protecting one Tier 2 shard or whole sealed segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShardDigest(pub ChunkId);

impl ShardDigest {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(ChunkId::from_bytes(bytes))
    }

    pub const fn as_chunk_id(self) -> ChunkId {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0.0
    }

    pub fn to_hex(self) -> String {
        model::hex::encode(&self.0.0)
    }

    pub fn from_hex(input: &str) -> Result<Self> {
        let bytes = model::hex::decode_array_lower::<32>(
            input,
            "shard BLAKE3 digest must be 64 lowercase hex digits",
        )?;
        Ok(Self(ChunkId(bytes)))
    }
}

impl From<ChunkId> for ShardDigest {
    fn from(value: ChunkId) -> Self {
        Self(value)
    }
}

impl From<ShardDigest> for ChunkId {
    fn from(value: ShardDigest) -> Self {
        value.0
    }
}

impl fmt::Display for ShardDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for ShardDigest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_hex(s)
    }
}

impl Serialize for ShardDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ShardDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_hex(&text).map_err(de::Error::custom)
    }
}

/// Verified metadata for one stored Tier 2 shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardMeta {
    pub key: ShardKey,
    pub len: u64,
    pub digest: ShardDigest,
    pub manifest_epoch: u64,
}

impl ShardMeta {
    pub fn validate(&self) -> Result<()> {
        self.key.validate()?;
        if self.len == 0 || self.len > MAX_SEGMENT_BYTES || self.manifest_epoch == 0 {
            return Err(Error::InvalidArgument(
                "invalid shard metadata length or manifest epoch".into(),
            ));
        }
        Ok(())
    }
}

/// Synchronous Tier 2 content-verified shard storage & transport port.
///
/// Implemented by `replication::LocalShardStore` locally and by
/// `transport::replication::ReplicationClient` over authenticated TCP/mTLS.
pub trait ShardStore: Send + Sync {
    fn replica_id(&self) -> ReplicaId;

    /// Stream-write a shard, verifying exact `meta.len` and BLAKE3 `meta.digest`
    /// before atomically making it durable. Idempotent for an identical verified shard.
    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()>;

    /// Stream-read the complete verified shard into `output`.
    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta>;

    /// Stream-read `[offset .. offset + length)` from the shard into `output`.
    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta>;

    /// Probe shard presence/metadata; when `verify_checksum` is true, scrubs on-disk bytes
    /// against the stored BLAKE3 digest and fails closed with `Error::Corruption` on bit-rot.
    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta>;

    /// Idempotently delete a shard (returns `Ok(())` if already absent).
    fn delete_shard(&self, key: ShardKey) -> Result<()>;
}
