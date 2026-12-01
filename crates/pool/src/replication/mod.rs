//! 2-Tier Asymmetric Replication engine for `pool`:
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**:
//!   - [`ReplState`], [`ReplMeta`], [`ManifestStore`], [`ManifestView`] (`\x80repl/` metadata)
//!   - [`CatchupLog`] (bounded BLAKE3-framed durable log serving `FetchLog`)
//!   - [`QuorumCoordinator`] (`r - 1` persistent bounded peer-sender threads, quorum-before-visible,
//!     stale-term fencing, `LogGap` backfill, `read_fence`)
//!   - [`ReplicaApplier`] (deterministic follower `QuorumReplica` + `catch_up_from`)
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
mod healer;
mod orphan_gc;
mod quorum;
mod reader;
mod sealer;
mod shard_store;
mod state;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub use applier::{CatchupReport, ReplicaApplier, StepDownHook};
pub use auto_sealer::{
    AutoSealReport, AutoSealer, AutoSealerConfig, has_sufficient_domains,
    read_closed_segment_bytes, segment_id_for_ref,
};
pub use catchup::{CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, FetchSlice};
pub use contracts::replication::{AutoSealStats, OrphanShardGcStats};
pub use healer::{Clock, ClusterSnapshot, DEFAULT_ORPHAN_DELETE_GRACE_MS, SelfHealer, SystemClock};
pub use orphan_gc::{
    DEFAULT_ORPHAN_GRACE_WINDOW_MS, OrphanShardGc, OrphanShardGcConfig, RetireStripeReport,
    ReverseScrubReport, SweepPendingDeletesReport,
};
pub use quorum::{QuorumConfig, QuorumCoordinator, QuorumPeer};
pub use reader::{ErasureReader, ReadReport};
pub use sealer::{AutoSealDecision, SealRequest, SegmentSealer};
pub use shard_store::{LocalShardEntry, LocalShardStore};
pub use state::{
    MANIFEST_MUTATION_MAGIC, META_KEY, ManifestStore, ManifestView, OrphanReason,
    PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplMeta, ReplState, STRIPE_PREFIX,
};

pub(crate) use state::{
    ManifestPreparedContext, ManifestPreparedStage, checkpoint_manifest, matches_manifest_decision,
};
