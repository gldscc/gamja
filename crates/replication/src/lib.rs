#![forbid(unsafe_code)]
//! 2-Tier Asymmetric Replication engine:
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**:
//!   - [`ReplState`], [`ReplMeta`], [`ManifestStore`] (`\x80repl/` metadata) and `RPL1` approval
//!     prepare/decode/checkpoint primitives ([`ManifestPreparedStage`], [`DecodedManifestRecord`],
//!     [`checkpoint_manifest`], [`matches_manifest_decision`])
//!   - [`ReplicatedLog`] & [`ApprovalApplyPort`] (the approval journal as the single replicated-log
//!     authority; commit, truncation of the uncommitted suffix, and the one shipping read path)
//!   - [`CatchupLog`] (bounded BLAKE3-framed archive of committed entries derived from the journal)
//!   - [`QuorumCoordinator`] (`r - 1` persistent bounded peer-sender threads, quorum-before-visible,
//!     stale-term fencing, `LogGap` backfill, `read_fence`)
//!   - [`ReplicaApplier`] (deterministic follower `QuorumReplica` with Raft log matching, per-term
//!     vote exclusivity, `catch_up_from`, term claim and verified leadership attachment)
//!   - [`run_election`] (Raft-equivalent RPO=0 election: `ReadFence` probe, up-to-date ranking by
//!     `(last_term, last_order)`, one-vote-per-term `RequestVote`, follower catch-up, winner commit)
//! - **Tier 2 (Sealed Immutable 64 MiB Segments)**:
//!   - [`LocalShardStore`] (`GJSHD001` content-addressed BLAKE3-verified disk shard store)
//!   - [`SegmentSealer`] (64 KiB streaming `RS`/`LRC` encoder + parallel `PutShard` + Tier 1 manifest commit)
//!   - [`AutoSealer`] (background throttled closed-segment auto-sealer with clean insufficient-domain skip)
//!   - [`ErasureReader`] (direct fast path -> LRC local `k/l` pure-XOR -> global verified recovery)
//!   - [`SelfHealer`] (3 safety brakes: down-node ratio breaker, grace window w/ immediate bit-rot heal,
//!     token-bucket byte-rate throttle, plus durable `pending_shard_delete` relocation queue)
//!   - [`OrphanShardGc`] (grace-windowed remote `DeleteShard` sweep + fail-closed local reverse-scrub)

mod applier;
mod auto_sealer;
mod catchup;
mod election;
mod healer;
mod log;
mod orphan_gc;
mod placement_policy;
mod quorum;
mod reader;
mod sealer;
mod shard_store;
pub mod slab;
mod state;

#[cfg(test)]
mod behavior_tests;
#[cfg(test)]
mod election_tests;
#[cfg(test)]
pub(crate) mod test_support;

use std::time::Duration;

/// Canonical writer admission timeout for synchronous metadata transactions inside `replication`.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

pub use applier::{CatchupReport, ReplicaApplier, StepDownHook};
pub use auto_sealer::{
    AutoSealReport, AutoSealer, AutoSealerConfig, has_sufficient_domains,
    read_closed_segment_bytes, segment_id_for_ref,
};
pub use catchup::{CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, FetchSlice};
pub use contracts::replication::{AutoSealStats, OrphanShardGcStats};
pub use election::{ElectionOutcome, election_rank, run_election};
pub use healer::{
    Clock, ClusterSnapshot, REBALANCE_BYTES_PER_MBPS, RebalanceThrottle, SelfHealer, SystemClock,
};
pub use log::{ApprovalApplyPort, ReplicatedLog};
pub use orphan_gc::{
    DEFAULT_ORPHAN_DELETE_GRACE_MS, DEFAULT_ORPHAN_GRACE_WINDOW_MS, OrphanShardGc,
    OrphanShardGcConfig, RetireStripeReport, ReverseScrubReport, SweepPendingDeletesReport,
};
pub use placement_policy::placement_policy_from_record;
pub use quorum::{BatchGuard, QuorumConfig, QuorumCoordinator, QuorumPeer};
pub use reader::{ErasureReader, ReadReport};
pub use sealer::{AutoSealDecision, SealRequest, SealStripeRequest, SegmentSealer};
pub use shard_store::{LocalShardEntry, LocalShardStore};
pub use slab::{
    LocalSlabTransport, SlabErasureProfile, SlabFabric, SlabFabricConfig, SlabFabricStats,
    SlabS3FifoCache, SlabSegmentHeader, SlabShardTransport, SlabStripeHeader,
};
pub use state::{
    DecodedManifestRecord, MANIFEST_MUTATION_MAGIC, MAX_MANIFEST_SCAN_LIMIT, META_KEY,
    ManifestPreparedStage, ManifestStore, OrphanReason, PENDING_SHARD_DELETE_PREFIX,
    PendingShardDelete, ReplMeta, ReplState, STRIPE_PREFIX, checkpoint_manifest,
    decode_manifest_record, decode_stripe_manifest, decode_stripe_manifest_key,
    list_manifests_in_snapshot, matches_manifest_decision, prepare_manifest_delete,
    prepare_manifest_put, stripe_manifest_key,
};
