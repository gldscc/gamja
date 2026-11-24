//! Shared contracts for Gamja's 2-Tier Asymmetric Replication protocol.
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**: Quorum replication (`r >= 1`,
//!   `q = r / 2 + 1`, default `r = 3 / q = 2`) with strict authority term fencing,
//!   deterministic logical-ID apply, and bounded log catch-up.
//! - **Tier 2 (Sealed Immutable 64 MiB Segments)**: Erasure coding (`RS(k, m)` including
//!   pure-XOR `RS(2, 1)`, and `LRC(k, l, r)` such as `LRC(12, 2, 2)`) with BLAKE3-verified
//!   content-addressed shard storage, atomic Tier 1 `StripeManifest` commits, and
//!   bounded self-healing reconciliation with safety brakes.
//!
//! Pure contracts only: no TCP addresses, filesystem paths, or DB transactions cross
//! this boundary.

mod erasure;
mod quorum;
mod reconcile;

pub use erasure::{
    ErasureScheme, ShardDigest, ShardKey, ShardMeta, ShardPlacement, ShardStore, StripeManifest,
    StripeState,
};
pub use quorum::{
    FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
    ReplicateReply, ReplicatedBatch, ReplicatedEntry,
};
pub use reconcile::{
    BrakeReason, PeerStatus, ReconcilePolicy, ReconcileReport, ReplicaRole, ReplicationStatus,
    StripeHealth,
};

use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{fmt, str::FromStr};

/// Maximum replicas in one Tier 1 quorum group (`r = 1, 3, 5, 7`).
pub const MAX_REPLICAS_PER_GROUP: usize = 7;

/// Maximum approval records carried in one Tier 1 replicated batch (matches `approval::MAX_BATCH`).
pub const MAX_REPLICATED_BATCH_ENTRIES: usize = 8;

/// Maximum logical mutation descriptor bytes per replicated entry (matches one 4 KiB page).
pub const MAX_REPLICATED_ENTRY_MUTATION_BYTES: usize = 4096;

/// Maximum aggregate payload bytes across all entries in one replicated batch (8 * 1 MiB).
pub const MAX_REPLICATED_BATCH_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum batches returned in one `FetchLog` response.
pub const MAX_FETCH_LOG_ENTRIES: usize = 64;

/// Maximum aggregate payload bytes returned in one `FetchLog` response.
pub const MAX_FETCH_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Maximum total shards (`data + parity`) in one Tier 2 erasure stripe.
pub const MAX_SHARDS_PER_STRIPE: usize = 32;

/// Maximum logical byte length of one sealed immutable Tier 2 segment (64 MiB).
pub const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Cache-friendly stripe chunk size (64 KiB) matching `erasure::STRIPE_CHUNK_BYTES`.
pub const STRIPE_CHUNK_BYTES: usize = 64 * 1024;

/// Strict majority quorum size (`floor(r / 2) + 1`) for a group of `replicas` voters.
pub const fn quorum_size(replicas: usize) -> usize {
    replicas / 2 + 1
}

macro_rules! define_hex_id {
    ($(#[$meta:meta])* $name:ident, $err:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            pub fn validate(self) -> Result<()> {
                if self.0 == [0; 16] {
                    return Err(Error::InvalidArgument($err));
                }
                Ok(())
            }

            pub fn to_hex(self) -> String {
                encode_hex(&self.0)
            }

            pub fn from_hex(input: &str) -> Result<Self> {
                let bytes = decode_hex::<16>(input, $err)?;
                let id = Self(bytes);
                id.validate()?;
                Ok(id)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self> {
                Self::from_hex(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::from_hex(&text).map_err(de::Error::custom)
            }
        }
    };
}

define_hex_id!(
    /// Persistent identity of one storage replica (never an IP address or file path).
    ReplicaId,
    "replica ID must be 32 lowercase hex digits and nonzero"
);

define_hex_id!(
    /// Persistent identity of one Tier 1 Quorum replication group.
    ReplicaGroupId,
    "replica group ID must be 32 lowercase hex digits and nonzero"
);

define_hex_id!(
    /// Immutable content-addressed identity of one sealed Tier 2 segment.
    SegmentId,
    "segment ID must be 32 lowercase hex digits and nonzero"
);

/// Strictly monotonic authority fencing term for Tier 1 leadership.
/// `AuthorityTerm(0)` denotes an uninitialized term; active leaders hold `>= 1`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct AuthorityTerm(pub u64);

impl AuthorityTerm {
    pub const ZERO: Self = Self(0);

    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument("authority term must be nonzero"));
        }
        Ok(())
    }

    pub fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(Error::InvalidArgument("authority term exhausted"))
    }
}

impl fmt::Display for AuthorityTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub(crate) fn encode_hex<const N: usize>(bytes: &[u8; N]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(N * 2);
    for &byte in bytes {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    let raw = input.as_bytes();
    if raw.len() != N * 2 {
        return Err(Error::InvalidArgument(err));
    }
    let mut out = [0u8; N];
    let (pairs, _) = raw.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = nibble(pair[0], err)?;
        let lo = nibble(pair[1], err)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(byte: u8, err: &'static str) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Error::InvalidArgument(err)),
    }
}

pub(crate) fn valid_domain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) mod chunk_id_hex {
    use super::{decode_hex, encode_hex};
    use model::ChunkId;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &ChunkId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(&value.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ChunkId, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = decode_hex::<32>(&text, "BLAKE3 digest must be 64 lowercase hex digits")
            .map_err(de::Error::custom)?;
        Ok(ChunkId(bytes))
    }
}

pub(crate) mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Bytes,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value.as_ref())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Bytes, D::Error> {
        let vec = Vec::<u8>::deserialize(deserializer)?;
        Ok(Bytes::from(vec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use model::ChunkId;

    fn replica(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn group(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn segment(n: u8) -> SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        SegmentId(b)
    }

    fn sample_entry(order: u64, payload: &[u8]) -> ReplicatedEntry {
        ReplicatedEntry {
            order,
            epoch: 1,
            origin_incarnation: [7u8; 16],
            origin_sequence: order,
            mutation: b"BLK1payload-meta".to_vec(),
            payload: Bytes::copy_from_slice(payload),
            payload_hash: ChunkId::from_bytes(payload),
        }
    }

    #[test]
    fn quorum_math_and_hex_ids_enforce_bounds() -> Result<()> {
        assert_eq!(quorum_size(1), 1);
        assert_eq!(quorum_size(2), 2);
        assert_eq!(quorum_size(3), 2);
        assert_eq!(quorum_size(5), 3);
        assert_eq!(quorum_size(7), 4);

        assert!(ReplicaId([0; 16]).validate().is_err());
        assert!(ReplicaGroupId([0; 16]).validate().is_err());
        assert!(SegmentId([0; 16]).validate().is_err());
        assert!(AuthorityTerm::ZERO.validate().is_err());
        assert_eq!(AuthorityTerm(1).next()?, AuthorityTerm(2));
        assert!(AuthorityTerm(u64::MAX).next().is_err());

        let id = replica(0xab);
        let hex = id.to_hex();
        assert_eq!(hex.len(), 32);
        assert_eq!(ReplicaId::from_hex(&hex)?, id);
        // Reject uppercase, wrong length, and all-zero hex.
        assert!(ReplicaId::from_hex(&hex.to_ascii_uppercase()).is_err());
        assert!(ReplicaId::from_hex("00000000000000000000000000000000").is_err());
        assert!(ReplicaId::from_hex("abcd").is_err());
        Ok(())
    }

    #[test]
    fn replicated_batch_validates_contiguity_and_blake3() -> Result<()> {
        let mut batch = ReplicatedBatch {
            group: group(1),
            term: AuthorityTerm(3),
            leader: replica(1),
            prev_order: 10,
            prev_term: AuthorityTerm(2),
            leader_commit: 10,
            entries: vec![sample_entry(11, b"alpha"), sample_entry(12, b"beta")],
        };
        batch.validate()?;
        assert_eq!(batch.first_order(), 11);
        assert_eq!(batch.last_order(), 12);
        assert_eq!(batch.total_payload_bytes(), 9);
        let digest = batch.batch_digest();

        // Corrupt payload triggers Corruption error.
        let mut corrupt = batch.clone();
        corrupt.entries[1].payload = Bytes::from_static(b"BETA");
        assert!(matches!(corrupt.validate(), Err(Error::Corruption(_))));

        // Non-contiguous order triggers InvalidArgument.
        let mut gap = batch.clone();
        gap.entries[1].order = 13;
        assert!(matches!(gap.validate(), Err(Error::InvalidArgument(_))));

        // prev_term > term rejected.
        let mut bad_term = batch.clone();
        bad_term.prev_term = AuthorityTerm(4);
        assert!(matches!(
            bad_term.validate(),
            Err(Error::InvalidArgument(_))
        ));

        // Empty entries rejected.
        batch.entries.clear();
        assert!(matches!(batch.validate(), Err(Error::InvalidArgument(_))));

        // Digest changes when mutation changes.
        let mut altered = ReplicatedBatch {
            group: group(1),
            term: AuthorityTerm(3),
            leader: replica(1),
            prev_order: 10,
            prev_term: AuthorityTerm(2),
            leader_commit: 10,
            entries: vec![sample_entry(11, b"alpha"), sample_entry(12, b"beta")],
        };
        assert_eq!(altered.batch_digest(), digest);
        altered.entries[0].mutation[0] ^= 1;
        assert_ne!(altered.batch_digest(), digest);
        Ok(())
    }

    #[test]
    fn stripe_manifest_rejects_duplicate_nodes_replicas_and_bad_geometry() -> Result<()> {
        let scheme = ErasureScheme::RS_2_1;
        scheme.validate()?;
        assert_eq!(scheme.data_shards(), 2);
        assert_eq!(scheme.parity_shards(), 1);
        assert_eq!(scheme.total_shards(), 3);
        assert_eq!(scheme.shard_bytes_for(101)?, 51);

        ErasureScheme::LRC_12_2_2.validate()?;
        assert_eq!(ErasureScheme::LRC_12_2_2.total_shards(), 16);
        assert!(
            ErasureScheme::Lrc {
                data_shards: 5,
                local_parities: 2,
                global_parities: 2,
            }
            .validate()
            .is_err()
        );
        assert!(
            ErasureScheme::Rs {
                data_shards: 20,
                parity_shards: 13,
            }
            .validate()
            .is_err()
        );

        let d = ShardDigest::from_bytes(b"shard");
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: segment(9),
            group: group(1),
            manifest_epoch: 1,
            scheme,
            segment_bytes: 101,
            shard_bytes: 51,
            segment_digest: ShardDigest::from_bytes(b"whole"),
            shards: vec![
                ShardPlacement {
                    shard_index: 0,
                    replica: replica(1),
                    node: "node-a".into(),
                    digest: d,
                },
                ShardPlacement {
                    shard_index: 1,
                    replica: replica(2),
                    node: "node-b".into(),
                    digest: d,
                },
                ShardPlacement {
                    shard_index: 2,
                    replica: replica(3),
                    node: "node-c".into(),
                    digest: d,
                },
            ],
            state: StripeState::Sealed,
            hot_local_released: false,
        };
        manifest.validate()?;
        assert_eq!(manifest.shard_meta(1)?.len, 51);

        // Duplicate node rejected.
        let mut dup_node = manifest.clone();
        dup_node.shards[2].node = "node-a".into();
        assert!(matches!(
            dup_node.validate(),
            Err(Error::InvalidArgument(_))
        ));

        // Duplicate replica rejected.
        let mut dup_rep = manifest.clone();
        dup_rep.shards[2].replica = replica(1);
        assert!(matches!(dup_rep.validate(), Err(Error::InvalidArgument(_))));

        // Wrong shard_bytes rejected.
        let mut bad_bytes = manifest.clone();
        bad_bytes.shard_bytes = 50;
        assert!(matches!(
            bad_bytes.validate(),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[test]
    fn reconcile_policy_brake_ratios_use_exact_integer_math() -> Result<()> {
        let policy = ReconcilePolicy::default();
        policy.validate()?;
        // Default 3334 bps (33.34%): 1/3 down = 3333.33 bps -> allowed; 2/3 down = 6666.66 bps -> brake!
        assert!(!policy.exceeds_unhealthy_ratio(1, 3));
        assert!(policy.exceeds_unhealthy_ratio(2, 3));
        // 5/16 down = 3125 bps -> allowed; 6/16 down = 3750 bps -> brake!
        assert!(!policy.exceeds_unhealthy_ratio(5, 16));
        assert!(policy.exceeds_unhealthy_ratio(6, 16));
        assert!(!policy.exceeds_unhealthy_ratio(0, 0));
        Ok(())
    }
}
