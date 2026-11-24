//! Raw block volume foundations: explicit format, bounded pages, COW roots and recovery.
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod address;
#[cfg_attr(target_os = "linux", forbid(unsafe_code))]
pub mod budget;
pub mod device;
#[forbid(unsafe_code)]
pub mod format;
#[forbid(unsafe_code)]
pub mod journal;
#[forbid(unsafe_code)]
pub mod page;
#[forbid(unsafe_code)]
pub mod space;
#[forbid(unsafe_code)]
pub mod telemetry;
#[forbid(unsafe_code)]
pub mod transaction;
pub mod tree;

pub use address::Address;
pub use budget::{BudgetTelemetry, Limits, MIN_AUTO_MEMORY_BYTES, SystemMemory};
pub use model::{Error, Result};
pub use transaction::{
    CacheTelemetry, Export, Maintenance, MemoryTelemetry, NodeJournalAdmission, Row, Scan,
    Snapshot, Store, Transaction, Value,
};
pub const PAGE_BYTES: usize = 4096;
pub const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
