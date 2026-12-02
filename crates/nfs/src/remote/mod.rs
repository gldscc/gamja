//! Remote NFSv4 filesystem adapter over `contracts::files::FilesPort` and
//! `contracts::containers::Directory`.
//!
//! Bridges any remote (or local) `FilesPort` — such as `transport::FilesClient` talking to
//! `gamja-agent:7000` — into `nfs::FileSystem` and `nfs::filesystem::routing::MountRouter`
//! with ZERO dependency on `pool`, `filesystem`, or `volume`.

mod export;
mod router;

#[cfg(test)]
mod tests;

pub use export::RemoteExport;
pub use router::{RemoteExports, RemoteFilesFactory, RemoteMountRouter};

use crate::wire::{
    ACCESS, DELAY, EXIST, INVAL, IO, ISDIR, NOENT, NOSPC, NOTDIR, NOTEMPTY, NfsError, PERM,
    RESOURCE, ROFS, STALE,
};
use contracts::files::FilesError;

/// Map a domain [`FilesError`] into its exact RFC 7530 [`NfsError`] status code.
pub fn map_files_error(error: FilesError) -> NfsError {
    NfsError(match error {
        FilesError::NotFound => NOENT,
        FilesError::Exists => EXIST,
        FilesError::NotDirectory => NOTDIR,
        FilesError::IsDirectory => ISDIR,
        FilesError::NotEmpty => NOTEMPTY,
        FilesError::Invalid { .. } => INVAL,
        FilesError::Stale => STALE,
        FilesError::Permission => PERM,
        FilesError::Access => ACCESS,
        FilesError::ReadOnly => ROFS,
        FilesError::NoSpace => NOSPC,
        FilesError::Resource { .. } => RESOURCE,
        FilesError::Conflict { .. } => DELAY,
        FilesError::Io { .. } => IO,
    })
}

pub(super) fn map_model_error(error: model::Error) -> NfsError {
    NfsError(match error {
        model::Error::NotFound => STALE,
        model::Error::Conflict(_) => DELAY,
        model::Error::ResourceExhausted(_) => RESOURCE,
        model::Error::Unauthorized => ACCESS,
        model::Error::InvalidArgument(_) | model::Error::InvalidInput(_) => INVAL,
        _ => IO,
    })
}
