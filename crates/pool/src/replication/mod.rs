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
//!   - [`ErasureReader`] (direct fast path -> LRC local `k/l` pure-XOR -> global verified recovery)
//!   - [`SelfHealer`] (3 safety brakes: down-node ratio breaker, grace window w/ immediate bit-rot heal,
//!     token-bucket byte-rate throttle)

mod applier;
mod catchup;
mod healer;
mod quorum;
mod reader;
mod sealer;
mod shard_store;
mod state;

#[cfg(test)]
mod tests;

pub use applier::{CatchupReport, ReplicaApplier};
pub use catchup::{CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, FetchSlice};
pub use healer::{Clock, ClusterSnapshot, SelfHealer, SystemClock};
pub use quorum::{QuorumConfig, QuorumCoordinator, QuorumPeer};
pub use reader::{ErasureReader, ReadReport};
pub use sealer::{SealRequest, SegmentSealer};
pub use shard_store::LocalShardStore;
pub use state::{
    MANIFEST_MUTATION_MAGIC, META_KEY, ManifestStore, ManifestView, ReplMeta, ReplState,
    STRIPE_PREFIX,
};

pub(crate) use state::{
    ManifestPreparedContext, ManifestPreparedStage, checkpoint_manifest, matches_manifest_decision,
};
