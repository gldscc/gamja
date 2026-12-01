#![forbid(unsafe_code)]
//! Attribute, export ID, and error mapping helpers for [`super::ProjectedFilesAdapter`].

use crate::{
    files::{FileAttributes, FileKind, FileTime, FilesError},
    unified_view::{ProjectedInode, ProjectedInodeKind, ProjectionId},
};
use model::Error;

pub(super) fn to_file_attributes(node: &ProjectedInode) -> FileAttributes {
    let kind = match node.kind {
        ProjectedInodeKind::Directory => FileKind::Directory,
        ProjectedInodeKind::File => FileKind::File,
    };
    let time = FileTime {
        seconds: i64::try_from(node.mtime_secs).unwrap_or(i64::MAX),
        nanos: 0,
    };
    FileAttributes {
        inode: node.inode,
        generation: 1,
        kind,
        size: node.size_bytes,
        mode: node.mode,
        uid: 0,
        gid: 0,
        nlink: if kind == FileKind::Directory { 2 } else { 1 },
        change: derive_change_counter(node),
        atime: time,
        mtime: time,
        ctime: time,
        exclusive_verifier: None,
    }
}

fn derive_change_counter(node: &ProjectedInode) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&node.inode.to_be_bytes());
    hasher.update(&node.size_bytes.to_be_bytes());
    hasher.update(&node.mtime_secs.to_be_bytes());
    hasher.update(&(node.spans.len() as u64).to_be_bytes());
    for span in &node.spans {
        hasher.update(&span.logical_offset.to_be_bytes());
        hasher.update(&span.length.to_be_bytes());
        hasher.update(&span.chunk_id);
    }
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest.as_bytes()[0],
        digest.as_bytes()[1],
        digest.as_bytes()[2],
        digest.as_bytes()[3],
        digest.as_bytes()[4],
        digest.as_bytes()[5],
        digest.as_bytes()[6],
        digest.as_bytes()[7],
    ])
    .max(1)
}

pub(super) fn derive_export_id(projection_id: &ProjectionId) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/projection-export-id/v1");
    hasher.update(projection_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    out
}

/// Map a projection-layer [`model::Error`] into a POSIX [`FilesError`].
pub fn map_proj_error(error: Error) -> FilesError {
    match error {
        Error::Unauthorized => FilesError::Permission,
        Error::NotFound => FilesError::NotFound,
        Error::Conflict(message) => {
            if message.contains("already exists") {
                FilesError::Exists
            } else if message.contains("not empty") {
                FilesError::NotEmpty
            } else {
                FilesError::Conflict { message }
            }
        }
        Error::InvalidArgument(message) => map_invalid_proj_error(message),
        Error::InvalidInput(message) => map_invalid_proj_error(&message),
        other => FilesError::from(other),
    }
}

fn map_invalid_proj_error(message: &str) -> FilesError {
    if message.contains("not a directory") {
        FilesError::NotDirectory
    } else if message.contains("directory inode") {
        FilesError::IsDirectory
    } else {
        FilesError::Invalid {
            message: message.to_owned(),
        }
    }
}
