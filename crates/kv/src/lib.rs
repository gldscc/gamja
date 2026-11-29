#![forbid(unsafe_code)]
//! Typed transactional tables over a shared native COW root.
mod database;
mod encoding;
mod guard;
mod range;
mod table;
mod transaction;
mod types;

pub use database::Database;
pub use guard::AccessGuard;
pub use model::{Error, Result};
pub use range::Range;
pub use table::{ReadOnlyTable, Table};
pub use transaction::{NativeReadStamp, ReadTransaction, WriteTransaction};
pub use types::{Key, TableDefinition, TypeName, Value};
pub use volume::Transaction as NativeTransaction;
pub use volume::{Snapshot, budget::MemoryLease};
