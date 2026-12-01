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

use crate::{
    filesystem::{Attributes, Kind, SetAttributes, Time},
    wire::{
        ACCESS, DELAY, EXIST, INVAL, IO, ISDIR, NOENT, NOSPC, NOTDIR, NOTEMPTY, NfsError, PERM,
        RESOURCE, ROFS, STALE,
    },
};
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError};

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

fn map_time_from_port(t: FileTime) -> Time {
    Time {
        seconds: t.seconds,
        nanos: t.nanos,
    }
}

fn map_time_to_port(t: Time) -> FileTime {
    FileTime {
        seconds: t.seconds,
        nanos: t.nanos,
    }
}

pub(super) fn map_attrs(a: FileAttributes) -> Attributes {
    Attributes {
        inode: a.inode,
        generation: a.generation,
        kind: match a.kind {
            FileKind::File => Kind::File,
            FileKind::Directory => Kind::Directory,
            FileKind::Symlink => Kind::Symlink,
        },
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        nlink: a.nlink,
        change: a.change,
        atime: map_time_from_port(a.atime),
        mtime: map_time_from_port(a.mtime),
        ctime: map_time_from_port(a.ctime),
        exclusive_verifier: a.exclusive_verifier,
    }
}

pub(super) fn map_set_attrs(a: &SetAttributes) -> FileSetAttributes {
    FileSetAttributes {
        size: a.size,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        atime: a.atime.map(map_time_to_port),
        mtime: a.mtime.map(map_time_to_port),
        atime_now: a.atime_now,
        mtime_now: a.mtime_now,
        symlink_target: a.symlink_target.clone(),
    }
}

pub(super) fn map_kind_to_port(kind: Kind) -> FileKind {
    match kind {
        Kind::File => FileKind::File,
        Kind::Directory => FileKind::Directory,
        Kind::Symlink => FileKind::Symlink,
    }
}
