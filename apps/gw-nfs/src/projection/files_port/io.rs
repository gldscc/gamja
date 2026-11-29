//! File attribute mapping, read/write data path, and error conversion for `ProjectionFilesPort`.

use super::ProjectionFilesPort;
use contracts::{
    files::{
        FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError, FilesResult,
        MAX_WRITE_GROUP_OPS, WriteGroupError, WriteOp, WriteSlice,
    },
    unified_view::{ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionId},
};
use model::Error;
use std::io::{Cursor, Write};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

impl ProjectionFilesPort {
    pub(super) fn io_getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(false)?;
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        Ok(to_file_attributes(&node))
    }

    pub(super) fn io_setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.ensure_writable()?;
        if attributes.symlink_target.is_some() {
            return Err(FilesError::invalid("symlinks unsupported on projections"));
        }
        let cur = self.io_getattr(inode)?;
        if let Some(target_size) = attributes.size {
            if cur.kind != FileKind::File {
                return Err(FilesError::IsDirectory);
            }
            if target_size < cur.size {
                return Err(FilesError::invalid(
                    "shrinking truncate unsupported on projections",
                ));
            }
            if target_size > cur.size {
                let mut pos = cur.size;
                let mut rem = target_size - cur.size;
                let zeros = vec![0u8; STREAM_CHUNK_BYTES.min(rem as usize)];
                while rem > 0 {
                    let take = rem.min(zeros.len() as u64) as usize;
                    let wrote = self
                        .port
                        .write_overlay(
                            &self.projection_id,
                            inode,
                            pos,
                            &zeros[..take],
                            ProjectionActor::new(&self.principal, &self.roles),
                        )
                        .map_err(map_proj_error)?;
                    pos += wrote;
                    rem -= wrote;
                }
            }
        }
        Ok(())
    }

    pub(super) fn io_commit(&self, inode: u64) -> FilesResult<()> {
        self.ensure_writable()?;
        let _ = self.io_getattr(inode)?;
        Ok(())
    }

    pub(super) fn io_read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        self.ensure_not_quarantined(false)?;
        let mut cursor = Cursor::new(output);
        let len = cursor.get_ref().len() as u64;
        let read = self
            .port
            .read_range(
                &self.projection_id,
                inode,
                offset,
                len,
                ProjectionActor::new(&self.principal, &self.roles),
                &mut cursor,
            )
            .map_err(map_proj_error)?;
        Ok(read as usize)
    }

    pub(super) fn io_read_stream(
        &self,
        inode: u64,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        self.ensure_not_quarantined(false)?;
        self.port
            .read_range(
                &self.projection_id,
                inode,
                offset,
                length,
                ProjectionActor::new(&self.principal, &self.roles),
                output,
            )
            .map_err(map_proj_error)
    }

    pub(super) fn io_write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.ensure_writable()?;
        let n = self
            .port
            .write_overlay(
                &self.projection_id,
                inode,
                offset,
                input,
                ProjectionActor::new(&self.principal, &self.roles),
            )
            .map_err(map_proj_error)?;
        Ok(n as usize)
    }

    pub(super) fn io_write_checked(
        &self,
        inode: u64,
        generation: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.ensure_writable()?;
        let attrs = self.io_getattr(inode)?;
        if attrs.generation != generation {
            return Err(FilesError::Stale);
        }
        self.io_write(inode, offset, input)
    }

    pub(super) fn io_write_group(
        &self,
        ops: &[WriteOp],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let slices: Vec<WriteSlice<'_>> = ops
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        self.io_write_group_slices(&slices)
    }

    pub(super) fn io_write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        self.ensure_writable()
            .map_err(|error| WriteGroupError::Failed { error })?;
        for op in ops {
            let attrs = self
                .io_getattr(op.inode)
                .map_err(|error| WriteGroupError::Rejected {
                    inode: op.inode,
                    error,
                })?;
            if let Some(pre) = op.precondition {
                pre.check(&attrs)
                    .map_err(|error| WriteGroupError::Rejected {
                        inode: op.inode,
                        error,
                    })?;
            }
        }
        let mut counts = Vec::with_capacity(ops.len());
        for op in ops {
            let n = self
                .port
                .write_overlay(
                    &self.projection_id,
                    op.inode,
                    op.offset,
                    op.data,
                    ProjectionActor::new(&self.principal, &self.roles),
                )
                .map_err(|e| WriteGroupError::Failed {
                    error: map_proj_error(e),
                })?;
            counts.push(n as usize);
        }
        Ok(counts)
    }
}

fn to_file_attributes(node: &ProjectedInode) -> FileAttributes {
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

pub(super) fn derive_proj_export_id(projection_id: &ProjectionId) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja-gw-nfs/proj-export-id/v1");
    hasher.update(projection_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    out
}

pub(in crate::projection) fn map_proj_error(error: Error) -> FilesError {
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
        Error::InvalidArgument(message) => {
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
        other => FilesError::from(other),
    }
}
