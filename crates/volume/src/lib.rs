//! Raw block volume foundations: explicit format, bounded pages, COW roots and recovery.
pub mod address;
pub mod budget;
pub mod device;
pub mod format;
pub mod journal;
pub mod page;
pub mod space;
pub mod telemetry;
pub mod transaction;
pub mod tree;

pub use address::Address;
pub use budget::Limits;
pub use model::{Error, Result};
pub use transaction::{
    Export, Maintenance, NodeJournalAdmission, Row, Scan, Snapshot, Store, Transaction, Value,
};
pub const PAGE_BYTES: usize = 4096;
pub const SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
