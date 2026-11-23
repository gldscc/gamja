//! Typed transactional tables over a reference redb file or a shared native COW root.
mod database;
mod encoding;
mod guard;
mod range;
mod table;
mod transaction;

pub use database::{Builder, Database};
pub use guard::AccessGuard;
pub use model::{Error, Result};
pub use range::Range;
pub use redb::{
    CommitError, DatabaseError, Durability, Key, StorageError, TableDefinition, TableError,
    TableHandle, Value,
};
pub use table::{ReadOnlyTable, Table};
pub use transaction::{NativeReadStamp, ReadTransaction, WriteTransaction};
pub use volume::Transaction as NativeTransaction;
pub use volume::{Snapshot, budget::MemoryLease};
pub mod backends {
    pub use redb::backends::FileBackend;
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
    if matches!(
        boxed.downcast_ref::<redb::TableError>(),
        Some(
            redb::TableError::TableDoesNotExist(_)
                | redb::TableError::TableTypeMismatch { .. }
                | redb::TableError::TableIsMultimap(_)
                | redb::TableError::TableIsNotMultimap(_)
                | redb::TableError::TypeDefinitionChanged { .. }
                | redb::TableError::Storage(redb::StorageError::Corrupted(_))
        )
    ) || matches!(
        boxed.downcast_ref::<redb::StorageError>(),
        Some(redb::StorageError::Corrupted(_))
    ) || matches!(
        boxed.downcast_ref::<redb::DatabaseError>(),
        Some(
            redb::DatabaseError::Storage(redb::StorageError::Corrupted(_))
                | redb::DatabaseError::UpgradeRequired(_)
        )
    ) {
        return Error::Corruption(boxed.to_string());
    }
    let storage = boxed
        .downcast_ref::<redb::StorageError>()
        .or_else(|| match boxed.downcast_ref::<redb::TableError>() {
            Some(redb::TableError::Storage(error)) => Some(error),
            _ => None,
        })
        .or_else(|| match boxed.downcast_ref::<redb::DatabaseError>() {
            Some(redb::DatabaseError::Storage(error)) => Some(error),
            _ => None,
        })
        .or_else(|| match boxed.downcast_ref::<redb::TransactionError>() {
            Some(redb::TransactionError::Storage(error)) => Some(error),
            _ => None,
        });
    match storage {
        Some(redb::StorageError::Corrupted(_)) => return Error::Corruption(boxed.to_string()),
        Some(redb::StorageError::PreviousIo) => return Error::OutcomeUnknown(boxed.to_string()),
        Some(redb::StorageError::Io(error)) => {
            let kind = error.kind();
            return Error::Io(std::io::Error::new(kind, boxed));
        }
        _ => {}
    }
    if matches!(
        boxed.downcast_ref::<redb::TableError>(),
        Some(redb::TableError::TableAlreadyOpen(..))
    ) || matches!(
        boxed.downcast_ref::<redb::DatabaseError>(),
        Some(redb::DatabaseError::DatabaseAlreadyOpen)
    ) {
        return Error::Conflict(boxed.to_string());
    }
    Error::Backend(boxed)
}
