//! Raw block volume foundations: explicit format, bounded pages, COW roots and recovery.
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod address;
#[forbid(unsafe_code)]
pub mod block_container;
#[cfg_attr(target_os = "linux", forbid(unsafe_code))]
pub mod budget;
pub mod device;
#[forbid(unsafe_code)]
pub mod fault;
#[forbid(unsafe_code)]
pub mod format;
#[forbid(unsafe_code)]
pub mod journal;
#[forbid(unsafe_code)]
pub mod page;
#[forbid(unsafe_code)]
pub mod scan;
#[forbid(unsafe_code)]
pub mod space;
#[forbid(unsafe_code)]
pub mod telemetry;
#[cfg(test)]
pub(crate) mod test_support;
#[forbid(unsafe_code)]
pub mod transaction;
pub mod tree;

pub use address::Address;
pub use budget::{BudgetTelemetry, Limits, MIN_AUTO_MEMORY_BYTES, SystemMemory};
pub use device::{OnlineReclaimStats, SegmentRef};
pub use model::{Error, Result};
pub use scan::{AsScanPage, PageCursorIter, PageFetcher, SCAN_PAGE, SnapshotPageFetcher};
pub use transaction::{
    CacheTelemetry, DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_KV_COMMIT_TIMEOUT,
    DEFAULT_SNAPSHOT_PIN_TTL, DeviceQueueLimits, Export, HIGH_PRESSURE_DISK_USAGE_PCT, KvOp,
    Maintenance, MemoryTelemetry, NodeJournalAdmission, OverlayFlushStats, Row, Scan, Snapshot,
    SnapshotPinPolicy, Store, StoreRuntimeProfile, Transaction, Value,
};
pub const PAGE_BYTES: usize = 4096;
pub const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
