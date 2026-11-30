//! Tier 2 Erasure Coding contracts for immutable sealed 64 MiB segments.

use super::{
    MAX_SEGMENT_BYTES, MAX_SHARDS_PER_STRIPE, ReplicaGroupId, ReplicaId, SegmentId, valid_domain_id,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{
    collections::BTreeSet,
    fmt,
    io::{Read, Write},
    str::FromStr,
};

/// Erasure coding profile for a sealed Tier 2 segment stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ErasureScheme {
    /// Systematic Reed-Solomon `RS(k, m)` over `GF(2^8)`.
    /// `RS(2, 1)` executes on pure XOR for 3-node clusters (1.5x overhead).
    Rs { data_shards: u8, parity_shards: u8 },
    /// Local Reconstruction Code `LRC(k, l, r)` over `GF(2^8)`.
    /// `LRC(12, 2, 2)` provides 1.33x overhead with half-bandwidth `k / l` local single-shard repair.
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

impl ErasureScheme {
    /// 3-node pure-XOR scheme (1.5x storage overhead, tolerates 1 node loss).
    pub const RS_2_1: Self = Self::Rs {
        data_shards: 2,
        parity_shards: 1,
    };

    /// 6-node Reed-Solomon scheme (1.5x storage overhead, tolerates 2 node losses).
    pub const RS_4_2: Self = Self::Rs {
        data_shards: 4,
        parity_shards: 2,
    };

    /// 10-node Reed-Solomon scheme (1.25x storage overhead, tolerates 2 node losses).
    pub const RS_8_2: Self = Self::Rs {
        data_shards: 8,
        parity_shards: 2,
    };

    /// 16-node LRC scheme (1.33x storage overhead, 6-shard local XOR single-shard repair).
    pub const LRC_12_2_2: Self = Self::Lrc {
        data_shards: 12,
        local_parities: 2,
        global_parities: 2,
    };

    pub fn validate(self) -> Result<()> {
        match self {
            Self::Rs {
                data_shards,
                parity_shards,
            } => {
                if data_shards == 0 || parity_shards == 0 {
                    return Err(Error::InvalidArgument(
                        "RS data_shards and parity_shards must be >= 1",
                    ));
                }
                let total = usize::from(data_shards) + usize::from(parity_shards);
                if total > MAX_SHARDS_PER_STRIPE {
                    return Err(Error::InvalidArgument(
                        "RS total shards exceed MAX_SHARDS_PER_STRIPE",
                    ));
                }
                Ok(())
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                if data_shards == 0 || local_parities == 0 || global_parities == 0 {
                    return Err(Error::InvalidArgument(
                        "LRC data_shards, local_parities, and global_parities must be >= 1",
                    ));
                }
                if !data_shards.is_multiple_of(local_parities) {
                    return Err(Error::InvalidArgument(
                        "LRC data_shards must be evenly divisible by local_parities",
                    ));
                }
                let total = usize::from(data_shards)
                    + usize::from(local_parities)
                    + usize::from(global_parities);
                if total > MAX_SHARDS_PER_STRIPE {
                    return Err(Error::InvalidArgument(
                        "LRC total shards exceed MAX_SHARDS_PER_STRIPE",
                    ));
                }
                Ok(())
            }
        }
    }

    pub const fn data_shards(self) -> usize {
        match self {
            Self::Rs { data_shards, .. } | Self::Lrc { data_shards, .. } => data_shards as usize,
        }
    }

    pub const fn parity_shards(self) -> usize {
        match self {
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                local_parities,
                global_parities,
                ..
            } => local_parities as usize + global_parities as usize,
        }
    }

    pub const fn total_shards(self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    pub const fn min_surviving_shards(self) -> usize {
        self.data_shards()
    }

    /// Number of arbitrary simultaneous shard losses guaranteed recoverable by this code.
    pub const fn guaranteed_tolerable_losses(self) -> usize {
        match self {
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                global_parities, ..
            } => global_parities as usize + 1,
        }
    }

    /// Exact padded shard byte length (`ceil(segment_bytes / k)`) for `segment_bytes`.
    pub fn shard_bytes_for(self, segment_bytes: u64) -> Result<u64> {
        self.validate()?;
        if segment_bytes == 0 || segment_bytes > MAX_SEGMENT_BYTES {
            return Err(Error::InvalidArgument(
                "segment_bytes must be within 1..=MAX_SEGMENT_BYTES",
            ));
        }
        Ok(segment_bytes.div_ceil(self.data_shards() as u64))
    }
}

impl Default for ErasureScheme {
    fn default() -> Self {
        Self::RS_2_1
    }
}

/// Zero-knob Tier 2 erasure-coding selection policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErasurePolicy {
    /// Automatically scale Tier 1 replication factor and Tier 2 erasure scheme with cluster size.
    #[default]
    Auto,
    /// Operator-pinned Tier 2 erasure scheme override.
    Manual(ErasureScheme),
}

/// Deterministic resolution of Tier 1 replica factor and Tier 2 erasure coding scheme.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoSchemeResolution {
    pub tier1_replicas: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2_scheme: Option<ErasureScheme>,
    pub single_node_disk_ec: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_blocked_reason: Option<String>,
    pub next_upgrade_hint: String,
}

const fn scheme_durability_rank(scheme: Option<ErasureScheme>) -> (usize, usize) {
    match scheme {
        None => (0, 0),
        Some(s) => (s.guaranteed_tolerable_losses(), s.parity_shards()),
    }
}

fn format_next_upgrade_hint(healthy_nodes: usize, policy: ErasurePolicy) -> String {
    if matches!(policy, ErasurePolicy::Manual(_)) {
        return "manual erasure policy active (automatic tier upgrades disabled)".to_owned();
    }
    match healthy_nodes {
        0..=2 => {
            let need = 3 - healthy_nodes;
            format!(
                "add {need} more healthy node(s) (need 3) to enable RS(2,1) Tier 2 erasure coding"
            )
        }
        3..=5 => {
            let need = 6 - healthy_nodes;
            format!("add {need} more healthy node(s) (need 6) to upgrade from RS(2,1) to RS(4,2)")
        }
        6..=9 => {
            let need = 10 - healthy_nodes;
            format!("add {need} more healthy node(s) (need 10) to upgrade from RS(4,2) to RS(8,2)")
        }
        10..=15 => {
            let need = 16 - healthy_nodes;
            format!(
                "add {need} more healthy node(s) (need 16) to upgrade from RS(8,2) to LRC(12,2,2)"
            )
        }
        _ => "at maximum Tier 2 efficiency tier LRC(12,2,2)".to_owned(),
    }
}

/// Resolve Tier 1 replication factor and Tier 2 erasure scheme without manual tuning knobs,
/// enforcing a fail-closed guard against silent durability downgrades.
pub fn resolve_auto_erasure_scheme(
    policy: ErasurePolicy,
    healthy_nodes: usize,
    single_node_backing_devices: usize,
    single_node_disk_ec: bool,
    current_tier2_floor: Option<ErasureScheme>,
) -> AutoSchemeResolution {
    let (tier1_replicas, resolved_scheme, used_single_node_disk_ec) = match policy {
        ErasurePolicy::Auto => match healthy_nodes {
            0 => (0, None, false),
            1 => {
                if single_node_disk_ec && single_node_backing_devices >= 4 {
                    let scheme = if single_node_backing_devices >= 6 {
                        ErasureScheme::RS_4_2
                    } else {
                        ErasureScheme::RS_2_1
                    };
                    (1, Some(scheme), true)
                } else {
                    (1, None, false)
                }
            }
            2 => (2, None, false),
            3..=5 => (3, Some(ErasureScheme::RS_2_1), false),
            6..=9 => (3, Some(ErasureScheme::RS_4_2), false),
            10..=15 => (3, Some(ErasureScheme::RS_8_2), false),
            _ => (3, Some(ErasureScheme::LRC_12_2_2), false),
        },
        ErasurePolicy::Manual(scheme) => {
            let tier1 = healthy_nodes.min(3);
            let used_disk_ec = healthy_nodes == 1
                && single_node_disk_ec
                && single_node_backing_devices >= scheme.total_shards();
            (tier1, Some(scheme), used_disk_ec)
        }
    };

    let next_upgrade_hint = format_next_upgrade_hint(healthy_nodes, policy);
    let floor_rank = scheme_durability_rank(current_tier2_floor);
    let resolved_rank = scheme_durability_rank(resolved_scheme);

    if let Some(floor) = current_tier2_floor
        && floor_rank > resolved_rank
    {
        return AutoSchemeResolution {
            tier1_replicas,
            tier2_scheme: None,
            single_node_disk_ec: false,
            upgrade_blocked_reason: Some(format!(
                "fail-closed downgrade guard: current Tier 2 floor {floor:?} \
                 (tolerable_losses={}, parity={}) exceeds resolved {resolved_scheme:?} \
                 (tolerable_losses={}, parity={}) with {healthy_nodes} healthy node(s); \
                 holding new segment sealing",
                floor.guaranteed_tolerable_losses(),
                floor.parity_shards(),
                resolved_rank.0,
                resolved_rank.1,
            )),
            next_upgrade_hint,
        };
    }

    AutoSchemeResolution {
        tier1_replicas,
        tier2_scheme: resolved_scheme,
        single_node_disk_ec: used_single_node_disk_ec,
        upgrade_blocked_reason: None,
        next_upgrade_hint,
    }
}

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
                "shard_index exceeds MAX_SHARDS_PER_STRIPE",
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
                "invalid shard metadata length or manifest epoch",
            ));
        }
        Ok(())
    }
}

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
                "unsupported stripe manifest version",
            ));
        }
        self.segment.validate()?;
        self.group.validate()?;
        if self.manifest_epoch == 0 {
            return Err(Error::InvalidArgument(
                "stripe manifest epoch must be nonzero",
            ));
        }
        self.scheme.validate()?;
        let expected_shard_bytes = self.scheme.shard_bytes_for(self.segment_bytes)?;
        if self.shard_bytes != expected_shard_bytes {
            return Err(Error::InvalidArgument(
                "stripe manifest shard_bytes disagrees with segment_bytes and scheme",
            ));
        }
        let total = self.scheme.total_shards();
        if self.shards.len() != total {
            return Err(Error::InvalidArgument(
                "stripe manifest shard placement count differs from erasure scheme",
            ));
        }
        let mut seen_replicas = BTreeSet::new();
        let mut seen_nodes = BTreeSet::new();
        for (expected_idx, placement) in self.shards.iter().enumerate() {
            if usize::from(placement.shard_index) != expected_idx {
                return Err(Error::InvalidArgument(
                    "stripe manifest shard indices must be contiguous 0..total_shards",
                ));
            }
            placement.replica.validate()?;
            if !valid_domain_id(&placement.node) {
                return Err(Error::InvalidArgument(
                    "invalid failure-domain node identifier in stripe manifest",
                ));
            }
            if !seen_replicas.insert(placement.replica) {
                return Err(Error::InvalidArgument(
                    "stripe manifest places multiple shards on the same replica",
                ));
            }
            if !seen_nodes.insert(placement.node.as_str()) {
                return Err(Error::InvalidArgument(
                    "stripe manifest places multiple shards on the same failure-domain node",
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
                "shard_index out of bounds for manifest",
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

/// Synchronous Tier 2 content-verified shard storage & transport port.
///
/// Implemented by `pool::replication::LocalShardStore` locally and by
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
