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
pub mod telemetry_ring;
pub mod telemetry_rollup;
#[cfg(test)]
pub(crate) mod test_support;

use std::{sync::Arc, time::Duration};

/// Canonical bounded page size for internal B+Tree prefix scans inside `pool`.
pub(crate) const SCAN_PAGE: usize = volume::tree::MAX_SCAN;
/// Canonical writer admission timeout for synchronous metadata transactions inside `pool`.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

/// Narrow hexagonal storage port decoupling auxiliary pool services (`scrub`, `quota_ilm`,
/// `telemetry_rollup`, `backup::worm`) from [`Pool`] internals.
pub trait PoolStorageAccess: Send + Sync {
    /// Returns `true` when the underlying store has been fenced from further writes.
    fn is_fenced(&self) -> bool;

    /// Returns `true` when the underlying store is draining for maintenance or shutdown.
    fn is_draining(&self) -> bool;

    /// Read one committed value by raw key.
    fn get(&self, key: &[u8]) -> model::Result<Option<Vec<u8>>>;

    /// Capture a consistent point-in-time read snapshot.
    fn snapshot(&self) -> model::Result<volume::Snapshot>;

    /// Return the configured storage admission and transfer limits.
    fn limits(&self) -> volume::Limits;

    /// Return current device capacity and utilization statistics.
    fn storage_stats(&self) -> model::Result<volume::device::Stats>;

    /// Reserve bounded in-memory scratch capacity from the store budget.
    fn reserve_memory(&self, bytes: usize) -> model::Result<volume::budget::MemoryLease>;

    /// Execute a non-blocking write transaction against the underlying store.
    fn write_tx(
        &self,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()>;

    /// Execute a write transaction waiting up to `timeout` for writer admission.
    fn write_tx_wait(
        &self,
        timeout: Duration,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()>;

    /// Borrow the underlying `volume::Store` handle when a collaborator requires direct store access.
    fn raw_volume_store(&self) -> Arc<volume::Store>;

    /// Borrow the underlying `SlabFabric` port when backed by a full [`Pool`].
    fn slab_port(&self) -> Option<Arc<dyn contracts::slab::SlabPort>> {
        None
    }

    /// Bounded batch size for background checkpoint and rollup write transactions.
    fn checkpoint_batch_limit(&self) -> usize {
        16usize
            .min(self.limits().max_write_operations.saturating_sub(3))
            .max(1)
    }
}

/// Conversion helper allowing pool service constructors to accept `Arc<Pool>`,
/// `Arc<volume::Store>`, or any custom `Arc<dyn PoolStorageAccess>`.
pub trait IntoPoolStorageAccess {
    /// Convert `self` into a shared [`PoolStorageAccess`] trait object.
    fn into_storage_access(self) -> Arc<dyn PoolStorageAccess>;
}

impl IntoPoolStorageAccess for Arc<dyn PoolStorageAccess> {
    fn into_storage_access(self) -> Arc<dyn PoolStorageAccess> {
        self
    }
}

impl<T: PoolStorageAccess + 'static> IntoPoolStorageAccess for Arc<T> {
    fn into_storage_access(self) -> Arc<dyn PoolStorageAccess> {
        self
    }
}

impl IntoPoolStorageAccess for Arc<volume::Store> {
    fn into_storage_access(self) -> Arc<dyn PoolStorageAccess> {
        Arc::new(self)
    }
}

impl PoolStorageAccess for Arc<volume::Store> {
    fn is_fenced(&self) -> bool {
        volume::Store::is_fenced(self)
    }

    fn is_draining(&self) -> bool {
        volume::Store::is_draining(self)
    }

    fn get(&self, key: &[u8]) -> model::Result<Option<Vec<u8>>> {
        Ok(volume::Store::get(self, key)?.map(|v| v.as_slice().to_vec()))
    }

    fn snapshot(&self) -> model::Result<volume::Snapshot> {
        volume::Store::snapshot(self)
    }

    fn limits(&self) -> volume::Limits {
        volume::Store::limits(self).clone()
    }

    fn storage_stats(&self) -> model::Result<volume::device::Stats> {
        volume::Store::stats(self)
    }

    fn reserve_memory(&self, bytes: usize) -> model::Result<volume::budget::MemoryLease> {
        volume::Store::reserve_memory(self, bytes)
    }

    fn write_tx(
        &self,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()> {
        volume::Store::transaction(self, |tx| op(tx))
    }

    fn write_tx_wait(
        &self,
        timeout: Duration,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()> {
        volume::Store::transaction_wait(self, timeout, |tx| op(tx))
    }

    fn raw_volume_store(&self) -> Arc<volume::Store> {
        Arc::clone(self)
    }
}

impl PoolStorageAccess for Pool {
    fn is_fenced(&self) -> bool {
        self.store.is_fenced()
    }

    fn is_draining(&self) -> bool {
        self.store.is_draining()
    }

    fn get(&self, key: &[u8]) -> model::Result<Option<Vec<u8>>> {
        Ok(self.store.get(key)?.map(|v| v.as_slice().to_vec()))
    }

    fn snapshot(&self) -> model::Result<volume::Snapshot> {
        self.store.snapshot()
    }

    fn limits(&self) -> volume::Limits {
        self.store.limits().clone()
    }

    fn storage_stats(&self) -> model::Result<volume::device::Stats> {
        self.stats()
    }

    fn reserve_memory(&self, bytes: usize) -> model::Result<volume::budget::MemoryLease> {
        self.store.reserve_memory(bytes)
    }

    fn write_tx(
        &self,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()> {
        self.store.transaction(|tx| op(tx))
    }

    fn write_tx_wait(
        &self,
        timeout: Duration,
        op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> model::Result<()>,
    ) -> model::Result<()> {
        self.store.transaction_wait(timeout, |tx| op(tx))
    }

    fn raw_volume_store(&self) -> Arc<volume::Store> {
        self.raw_store()
    }

    fn slab_port(&self) -> Option<Arc<dyn contracts::slab::SlabPort>> {
        Some(Arc::clone(self.blob.slab()))
    }
}

pub use backup::{
    BackupManifest, BackupObjectInput, BackupVerifyReport, IncrementalBackupEngine, PitrTarget,
    RestoredObject, RestoredSnapshot, RestoredWormSnapshot, ScheduleEvaluation,
    SealWormSnapshotReq, SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy,
    WormLockStore, WormObjectInput,
};
pub use microstore::{DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard};
pub use objects::journal::approval as object_approval;
pub use owner::{Files, Objects, OfflinePool, Pool, SharedPool, files_approval};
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
pub use telemetry_ring::{
    DownsampleReport, FlushReport, OPS_KEY_PREFIX, RingRecord, RingRecoveryStats, RollupBucket,
    RollupResolution, TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer, TelemetryRollupStore,
    TelemetrySample,
};
