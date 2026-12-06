//! Durable Tier 1 replication metadata (`\x80repl/meta/v1`) and Tier 2 stripe
//! manifests (`\x80repl/stripes/v1/<seg_id>`) persisted inside `volume::Store`.
//!
//! All keys live under `b"\x80repl/"`, which is preserved untouched by logical GC
//! rewrites (`crates/pool/src/gc/rewrite.rs`).

mod codec;
mod store;
mod view;

#[cfg(test)]
mod tests;

pub use codec::{
    decode_manifest as decode_stripe_manifest, decode_stripe_key as decode_stripe_manifest_key,
    stripe_key as stripe_manifest_key,
};
pub use store::{ReplState, list_manifests_in_snapshot};
pub use view::{
    DecodedManifestRecord, ManifestPreparedStage, checkpoint_manifest, decode_manifest_record,
    matches_manifest_decision, prepare_manifest_delete, prepare_manifest_put,
};

use contracts::replication::{
    AuthorityTerm, ReplicaGroupId, ReplicaId, SegmentId, ShardKey, StripeManifest,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const META_KEY: &[u8] = b"\x80repl/meta/v1";
pub const STRIPE_PREFIX: &[u8] = b"\x80repl/stripes/v1/";
pub const PENDING_SHARD_DELETE_PREFIX: &[u8] = b"\x80repl/pending-shard-delete/v1/";
pub const MANIFEST_MUTATION_MAGIC: &[u8; 4] =
    &model::binary::Magic::ReplicationManifestMutation.as_4();
pub const MANIFEST_MUTATION_BYTES: usize = 4 + 16 + 8 + 1;
pub const META_CODEC_MAGIC: &[u8; 4] = &model::binary::Magic::ReplicationMeta.as_4();
pub const META_BINARY_BYTES: usize =
    4 + 2 + 16 + 16 + 8 + 8 + 8 + 16 + model::binary::BLAKE3_TRAILER_LEN;
pub const MANIFEST_CODEC_MAGIC: &[u8; 4] = &model::binary::Magic::ReplicationManifest.as_4();
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_SCAN_LIMIT: usize = 1024;
pub const PENDING_DELETE_CODEC_MAGIC: &[u8; 4] =
    &model::binary::Magic::ReplicationPendingDelete.as_4();
pub const PENDING_DELETE_BINARY_BYTES: usize =
    4 + 2 + 16 + 1 + 16 + 8 + 8 + 1 + 8 + model::binary::BLAKE3_TRAILER_LEN;
pub const MAX_PENDING_DELETE_BYTES: usize = 4 * 1024;
pub const MAX_PENDING_DELETE_SCAN_LIMIT: usize = 4096;

pub(super) const MAX_DOMAIN_ID_BYTES: usize = 128;
pub(super) const PENDING_DELETE_CODEC_VERSION: u16 = 1;
pub(super) const PENDING_DELETE_KEY_BYTES: usize = PENDING_SHARD_DELETE_PREFIX.len() + 16 + 1 + 16;
pub(super) const OP_PUT_MANIFEST: u8 = 1;
pub(super) const OP_DELETE_MANIFEST: u8 = 2;

/// Reason an obsolete Tier 2 shard was queued for grace-windowed deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    /// `SelfHealer` relocated the shard to a replacement failure-domain target.
    HealerRelocated,
    /// Online GC or an operator retired the parent `StripeManifest`.
    StripeRetired,
    /// A newer committed manifest epoch superseded this shard placement or digest.
    ManifestSuperseded,
    /// Local reverse-scrub detected an aged unreferenced shard.
    ReverseScrub,
}

/// Durable entry in `\x80repl/pending-shard-delete/v1/` deferring `DeleteShard`
/// until `grace_until_ms` so in-flight readers referencing prior manifest epochs complete cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingShardDelete {
    pub key: ShardKey,
    pub target_replica: ReplicaId,
    pub enqueued_at_ms: u64,
    pub grace_until_ms: u64,
    pub reason: OrphanReason,
}

impl PendingShardDelete {
    pub fn validate(&self) -> Result<()> {
        self.key.validate()?;
        self.target_replica.validate()?;
        if self.grace_until_ms < self.enqueued_at_ms {
            return Err(Error::InvalidArgument(
                "pending shard delete grace_until_ms precedes enqueued_at_ms".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StoredPendingShardDelete {
    pub(super) entry: PendingShardDelete,
    pub(super) shard_bytes: u64,
}

/// Durable Tier 1 replica authority and commit cursor stored at [`META_KEY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplMeta {
    pub version: u16,
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    /// Strictly monotonic fsynced authority fencing term (`0` only before first term).
    pub current_term: AuthorityTerm,
    /// Highest quorum-committed approval order persisted in `Store` metadata.
    pub committed_order: u64,
    /// Authority term of `committed_order` (`ZERO` iff `committed_order == 0`).
    pub committed_term: AuthorityTerm,
    /// The single candidate this replica granted leadership of `current_term` to (itself when it
    /// claimed the term). Cleared whenever `current_term` advances; never reassigned within a term,
    /// so at most one candidate can gather a quorum of grants per term.
    pub voted_for: Option<ReplicaId>,
}

impl ReplMeta {
    pub const VERSION: u16 = 2;

    /// Advance `current_term` to `term` if strictly higher, clearing the per-term vote.
    /// Returns whether the term changed.
    pub(crate) fn observe_term(&mut self, term: AuthorityTerm) -> bool {
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
            true
        } else {
            false
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported replication metadata version".into(),
            ));
        }
        self.group.validate()?;
        self.replica.validate()?;
        if let Some(candidate) = self.voted_for {
            candidate.validate()?;
        }
        if (self.voted_for.is_some() && self.current_term == AuthorityTerm::ZERO)
            || (self.committed_order == 0) != (self.committed_term == AuthorityTerm::ZERO)
            || self.committed_term > self.current_term
        {
            return Err(Error::Corruption(
                "inconsistent replication metadata term or commit cursor".into(),
            ));
        }
        Ok(())
    }
}

/// Abstract Tier 1 manifest persistence port used by [`super::SegmentSealer`],
/// [`super::AutoSealer`], [`super::SelfHealer`], and [`super::OrphanShardGc`].
///
/// Implemented directly by [`ReplState`] (standalone COW store) and by
/// `pool::approval::Runtime` (routing through Tier 1 Quorum `b"RPL1"` approval
/// when quorum replication is attached).
pub trait ManifestStore: Send + Sync {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>>;
    fn list_manifests(&self, after: Option<SegmentId>, limit: usize)
    -> Result<Vec<StripeManifest>>;
    fn commit_manifest(&self, manifest: &StripeManifest, expected_epoch: Option<u64>)
    -> Result<()>;
    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool>;
    fn count_manifests(&self) -> Result<u64>;
}

impl<T: ManifestStore + ?Sized> ManifestStore for Arc<T> {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        (**self).get_manifest(segment)
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        (**self).list_manifests(after, limit)
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        (**self).commit_manifest(manifest, expected_epoch)
    }

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        (**self).delete_manifest(segment, expected_epoch)
    }

    fn count_manifests(&self) -> Result<u64> {
        (**self).count_manifests()
    }
}
