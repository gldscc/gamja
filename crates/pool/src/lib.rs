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
pub mod replication;
pub mod roots;
pub mod scrub;
pub mod shield;
pub mod telemetry_ring;
pub mod telemetry_rollup;
#[cfg(test)]
pub(crate) mod test_support;
pub mod throttle;
pub use backup::{
    BackupManifest, BackupObjectInput, BackupVerifyReport, IncrementalBackupEngine, PitrTarget,
    RestoredObject, RestoredSnapshot, RestoredWormSnapshot, ScheduleEvaluation,
    SealWormSnapshotReq, SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy,
    WormLockStore,
};
pub use microstore::{DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard};
pub use objects::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES;
pub use objects::journal::approval as object_approval;
pub use owner::{Files, Objects, OfflinePool, Pool, SharedPool, files_approval};
pub use protocol::SYSTEM_DATASET;
pub use quota_ilm::{
    AtomicTokenBucket, IlmAction, IlmEvaluator, IlmObject, IlmPlan, IlmPlannedAction, IlmRule,
    IlmStorageClass, QuotaAdmission, QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope,
    QuotaUsage, RateLimitDecision,
};
pub use scrub::{BitRotScrubber, ScrubConfig, ScrubReport};
pub use shield::{ShieldDetector, is_precompressed_format};
pub use storage::{Finalization, UploadOutcome};
pub use telemetry_ring::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, RingRecord, RingRecoveryStats, RollupBucket,
    RollupResolution, TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer, TelemetryRollupStore,
    TelemetrySample,
};
pub use throttle::BandwidthBucket;
