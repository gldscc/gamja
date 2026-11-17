use model::{Error, Result};
use std::{error::Error as StdError, fs::File, path::Path};
pub(crate) fn validate_cache(bytes: usize) -> Result<()> {
    if bytes == 0 {
        return Err(Error::InvalidArgument("metadata cache must be nonzero"));
    }
    Ok(())
}

pub(crate) fn backend(error: impl StdError + Send + Sync + 'static) -> Error {
    let error: Box<dyn StdError + Send + Sync> = Box::new(error);
    let error = match error.downcast::<model::Error>() {
        Ok(error) => return *error,
        Err(error) => error,
    };
    if matches!(
        error.downcast_ref::<kv::TableError>(),
        Some(
            kv::TableError::TableDoesNotExist(_)
                | kv::TableError::TableTypeMismatch { .. }
                | kv::TableError::TableIsMultimap(_)
                | kv::TableError::TableIsNotMultimap(_)
                | kv::TableError::TypeDefinitionChanged { .. }
                | kv::TableError::Storage(kv::StorageError::Corrupted(_))
        )
    ) {
        return corrupt(&error.to_string());
    }
    if matches!(
        error.downcast_ref::<kv::StorageError>(),
        Some(kv::StorageError::Corrupted(_))
    ) || matches!(
        error.downcast_ref::<kv::DatabaseError>(),
        Some(
            kv::DatabaseError::Storage(kv::StorageError::Corrupted(_))
                | kv::DatabaseError::UpgradeRequired(_)
        )
    ) {
        return corrupt(&error.to_string());
    }
    Error::Backend(error)
}

pub(crate) fn unknown_commit(error: impl StdError + Send + Sync + 'static) -> Error {
    let error: Box<dyn StdError + Send + Sync> = Box::new(error);
    match error.downcast::<model::Error>() {
        Ok(error) => *error,
        Err(error) => Error::OutcomeUnknown(error.to_string()),
    }
}

pub(crate) fn corrupt(message: &str) -> Error {
    Error::Corruption(message.to_owned())
}
pub(crate) fn conflict(message: &str) -> Error {
    Error::Conflict(message.to_owned())
}

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
