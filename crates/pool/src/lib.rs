#![forbid(unsafe_code)]
//! Embedded raw volume pool. One owner publishes all logical tables through one COW root.
pub mod approval;
pub mod backup;
pub mod blob;
pub mod block;
pub mod branch;
pub mod evacuation;
mod filesystem;
pub mod gc;
pub mod microstore;
mod objects;
mod owner;
pub mod projection;
mod protocol;
pub mod quota_ilm;
pub mod roots;
pub mod scan;
pub mod scrub;
pub mod shield;
pub mod storage;
pub mod store_view;
pub mod telemetry_ring;
pub mod telemetry_rollup;
#[cfg(test)]
pub(crate) mod test_support;

use std::time::Duration;

/// Canonical bounded page size for internal B+Tree prefix scans inside `pool`.
pub(crate) const SCAN_PAGE: usize = volume::tree::MAX_SCAN;
/// Canonical writer admission timeout for synchronous metadata transactions inside `pool`.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

pub use backup::{
    BackupManifest, BackupObjectInput, BackupVerifyReport, IncrementalBackupEngine, PitrTarget,
    RestoredObject, RestoredSnapshot, RestoredWormSnapshot, ScheduleEvaluation,
    SealWormSnapshotReq, SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy,
    WormLockStore, WormObjectInput,
};
pub use microstore::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard, PrimaryDiskMicroStoreSpec,
    PrimaryMicroStoreSpec,
};
pub use objects::journal::approval as object_approval;
pub use owner::{Files, Objects, Pool, SharedPool, files_approval};
pub use protocol::SYSTEM_DATASET;
pub use quota_ilm::{
    AtomicTokenBucket, IlmAction, IlmEvaluator, IlmObject, IlmPlan, IlmPlannedAction, IlmRule,
    IlmStorageClass, QuotaAdmission, QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope,
    QuotaUsage, RateLimitDecision,
};
pub use roots::RootReference;
pub use scan::{AsScanPage, PageCursorIter, PageFetcher, SnapshotPageFetcher, scan_prefix_paged};
pub use scrub::{BitRotScrubber, ScrubConfig, ScrubReport};
pub use shield::{ShieldDetector, is_precompressed_format};
pub use storage::{Finalization, UploadOutcome};
pub use store_view::{ReadSnapshotPort, StoreTelemetryView};
pub use telemetry_ring::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, RingRecord, RingRecoveryStats, RollupBucket,
    RollupResolution, TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer, TelemetryRollupStore,
    TelemetrySample,
};
