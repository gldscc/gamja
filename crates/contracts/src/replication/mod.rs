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
    AutoSchemeResolution, ErasurePolicy, ErasureScheme, ShardDigest, ShardKey, ShardMeta,
    ShardPlacement, ShardStore, StripeManifest, StripeState, resolve_auto_erasure_scheme,
};
pub use quorum::{
    FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
    ReplicateReply, ReplicatedBatch, ReplicatedEntry,
};
pub use reconcile::{
    AutoSealStats, BrakeReason, OrphanShardGcStats, PeerStatus, ReconcilePolicy, ReconcileReport,
    ReplicaRole, ReplicationStatus, StripeHealth,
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
                model::hex::encode(&self.0)
            }

            pub fn from_hex(input: &str) -> Result<Self> {
                let bytes = model::hex::decode_array_lower::<16>(input, $err)?;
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

pub(crate) fn valid_domain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) mod chunk_id_hex {
    use model::{
        ChunkId,
        hex::{decode_array_lower, encode},
    };
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &ChunkId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(&value.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ChunkId, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes =
            decode_array_lower::<32>(&text, "BLAKE3 digest must be 64 lowercase hex digits")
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

    fn id16(n: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[15] = n;
        b
    }

    fn entry(order: u64, payload: &[u8]) -> ReplicatedEntry {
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
    fn quorum_ids_and_replicated_batch_validation() -> Result<()> {
        for (n, q) in [(1, 1), (2, 2), (3, 2), (5, 3), (7, 4)] {
            assert_eq!(quorum_size(n), q);
        }
        assert!(ReplicaId([0; 16]).validate().is_err());
        assert!(ReplicaGroupId([0; 16]).validate().is_err());
        assert!(SegmentId([0; 16]).validate().is_err());
        assert!(AuthorityTerm::ZERO.validate().is_err());
        assert_eq!(AuthorityTerm(1).next()?, AuthorityTerm(2));
        assert!(AuthorityTerm(u64::MAX).next().is_err());

        let id = ReplicaId(id16(0xab));
        let hex = id.to_hex();
        assert_eq!((hex.len(), ReplicaId::from_hex(&hex)?), (32, id));
        for bad in [hex.to_ascii_uppercase(), "0".repeat(32), "abcd".into()] {
            assert!(ReplicaId::from_hex(&bad).is_err());
        }

        let batch = ReplicatedBatch {
            group: ReplicaGroupId(id16(1)),
            term: AuthorityTerm(3),
            leader: ReplicaId(id16(1)),
            prev_order: 10,
            prev_term: AuthorityTerm(2),
            leader_commit: 10,
            entries: vec![entry(11, b"alpha"), entry(12, b"beta")],
        };
        batch.validate()?;
        assert_eq!(
            (
                batch.first_order(),
                batch.last_order(),
                batch.total_payload_bytes()
            ),
            (11, 12, 9)
        );
        let digest = batch.batch_digest();

        let mut corrupt = batch.clone();
        corrupt.entries[1].payload = Bytes::from_static(b"BETA");
        assert!(matches!(corrupt.validate(), Err(Error::Corruption(_))));

        for mutate in [
            (|b: &mut ReplicatedBatch| b.entries[1].order = 13) as fn(&mut ReplicatedBatch),
            |b| b.prev_term = AuthorityTerm(4),
            |b| b.entries.clear(),
        ] {
            let mut bad = batch.clone();
            mutate(&mut bad);
            assert!(matches!(bad.validate(), Err(Error::InvalidArgument(_))));
        }

        let mut altered = batch;
        assert_eq!(altered.batch_digest(), digest);
        altered.entries[0].mutation[0] ^= 1;
        assert_ne!(altered.batch_digest(), digest);
        Ok(())
    }

    #[test]
    fn stripe_manifest_and_auto_erasure_policy_bounds() -> Result<()> {
        let scheme = ErasureScheme::RS_2_1;
        scheme.validate()?;
        assert_eq!(
            (
                scheme.data_shards(),
                scheme.parity_shards(),
                scheme.total_shards(),
                scheme.shard_bytes_for(101)?
            ),
            (2, 1, 3, 51)
        );
        ErasureScheme::LRC_12_2_2.validate()?;
        assert_eq!(ErasureScheme::LRC_12_2_2.total_shards(), 16);
        assert!(
            ErasureScheme::Lrc {
                data_shards: 5,
                local_parities: 2,
                global_parities: 2
            }
            .validate()
            .is_err()
        );
        assert!(
            ErasureScheme::Rs {
                data_shards: 20,
                parity_shards: 13
            }
            .validate()
            .is_err()
        );

        let d = ShardDigest::from_bytes(b"shard");
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: SegmentId(id16(9)),
            group: ReplicaGroupId(id16(1)),
            manifest_epoch: 1,
            scheme,
            segment_bytes: 101,
            shard_bytes: 51,
            segment_digest: ShardDigest::from_bytes(b"whole"),
            shards: ["node-a", "node-b", "node-c"]
                .iter()
                .enumerate()
                .map(|(i, n)| ShardPlacement {
                    shard_index: i as u8,
                    replica: ReplicaId(id16((i + 1) as u8)),
                    node: (*n).into(),
                    digest: d,
                })
                .collect(),
            state: StripeState::Sealed,
            hot_local_released: false,
        };
        manifest.validate()?;
        assert_eq!(manifest.shard_meta(1)?.len, 51);
        for mutate in [
            (|m: &mut StripeManifest| m.shards[2].node = "node-a".into())
                as fn(&mut StripeManifest),
            |m| m.shards[2].replica = ReplicaId(id16(1)),
            |m| m.shard_bytes = 50,
        ] {
            let mut bad = manifest.clone();
            mutate(&mut bad);
            assert!(matches!(bad.validate(), Err(Error::InvalidArgument(_))));
        }

        let policy = ReconcilePolicy::default();
        policy.validate()?;
        for (u, t, ex) in [
            (1, 3, false),
            (2, 3, true),
            (5, 16, false),
            (6, 16, true),
            (0, 0, false),
        ] {
            assert_eq!(policy.exceeds_unhealthy_ratio(u, t), ex);
        }

        use ErasurePolicy as P;
        use ErasureScheme as E;
        let chk = |pol, n, d, ec, cur, t1, t2: Option<E>, sdec, blk, hint: &str| {
            let r = resolve_auto_erasure_scheme(pol, n, d, ec, cur);
            assert_eq!(r.tier1_replicas, t1);
            assert_eq!(r.tier2_scheme, t2);
            assert_eq!(r.single_node_disk_ec, sdec);
            assert_eq!(r.upgrade_blocked_reason.is_some(), blk);
            assert!(hint.is_empty() || r.next_upgrade_hint.contains(hint));
        };
        chk(P::Auto, 1, 4, false, None, 1, None, false, false, "2 more");
        chk(P::Auto, 1, 3, true, None, 1, None, false, false, "");
        chk(
            P::Auto,
            1,
            4,
            true,
            None,
            1,
            Some(E::RS_2_1),
            true,
            false,
            "",
        );
        chk(
            P::Auto,
            1,
            6,
            true,
            None,
            1,
            Some(E::RS_4_2),
            true,
            false,
            "",
        );
        chk(P::Auto, 2, 8, true, None, 2, None, false, false, "1 more");
        for n in [3, 5] {
            chk(
                P::Auto,
                n,
                1,
                false,
                None,
                3,
                Some(E::RS_2_1),
                false,
                false,
                "RS(4,2)",
            );
        }
        for n in [6, 9] {
            chk(
                P::Auto,
                n,
                1,
                false,
                Some(E::RS_2_1),
                3,
                Some(E::RS_4_2),
                false,
                false,
                "RS(8,2)",
            );
        }
        for n in [10, 15] {
            chk(
                P::Auto,
                n,
                1,
                false,
                Some(E::RS_4_2),
                3,
                Some(E::RS_8_2),
                false,
                false,
                "LRC(12,2,2)",
            );
        }
        for n in [16, 64] {
            chk(
                P::Auto,
                n,
                1,
                false,
                Some(E::RS_8_2),
                3,
                Some(E::LRC_12_2_2),
                false,
                false,
                "",
            );
        }
        for (n, cur, t1) in [(4, E::RS_4_2, 3), (12, E::LRC_12_2_2, 3), (2, E::RS_2_1, 2)] {
            chk(P::Auto, n, 1, false, Some(cur), t1, None, false, true, "");
        }
        chk(
            P::Manual(E::RS_4_2),
            3,
            1,
            false,
            None,
            3,
            Some(E::RS_4_2),
            false,
            false,
            "",
        );
        for ep in [P::default(), P::Manual(E::LRC_12_2_2)] {
            let s = serde_json::to_string(&ep).unwrap();
            assert_eq!(serde_json::from_str::<P>(&s).unwrap(), ep);
        }
        Ok(())
    }
}
