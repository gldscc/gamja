//! `FilesPort` adapter over `contracts::unified_view::ProjectionPort` for `gamja-gw-nfs`.

use crate::shield::NfsQuarantineSet;
use contracts::{
    FileProperty,
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime,
        FilesError, FilesExportInfo, FilesPort, FilesResult, MAX_DIR_PAGE_LIMIT,
        MAX_WRITE_GROUP_OPS, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
    unified_view::{
        ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionPort, ProjectionRef,
    },
};
use model::Error;
use std::{
    io::{Cursor, Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

const ROOT_INODE: u64 = 1;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Synchronous [`FilesPort`] bridge over `Arc<dyn ProjectionPort>` scoped to `(principal, roles)`.
pub(super) struct ProjectionFilesPort {
    port: Arc<dyn ProjectionPort>,
    projection_id: ProjectionId,
    principal: String,
    roles: Vec<String>,
    quarantine: Arc<NfsQuarantineSet>,
    export_id: [u8; 16],
    dataset: u64,
}

impl ProjectionFilesPort {
    pub(super) fn new(
        port: Arc<dyn ProjectionPort>,
        projection_id: ProjectionId,
        principal: String,
        roles: Vec<String>,
        quarantine: Arc<NfsQuarantineSet>,
    ) -> Self {
        let export_id = derive_proj_export_id(&projection_id);
        let dataset = u64::from_le_bytes([
            export_id[0],
            export_id[1],
            export_id[2],
            export_id[3],
            export_id[4],
            export_id[5],
            export_id[6],
            export_id[7],
        ]);
        Self {
            port,
            projection_id,
            principal,
            roles,
            quarantine,
            export_id,
            dataset,
        }
    }

    fn ensure_not_quarantined(&self, is_write: bool) -> FilesResult<()> {
        if self.quarantine.is_quarantined(&self.principal)
            && (is_write || self.quarantine.blocks_reads())
        {
            return Err(FilesError::Permission);
        }
        Ok(())
    }

    fn ensure_writable(&self) -> FilesResult<ProjectionRef> {
        self.ensure_not_quarantined(true)?;
        let record = self
            .port
            .get_projection(&self.projection_id)
            .map_err(map_proj_error)?;
        record
            .rbac
            .authorize(&self.principal, &self.roles, true)
            .map_err(map_proj_error)?;
        if record.mode.is_read_only() {
            return Err(FilesError::ReadOnly);
        }
        Ok(record)
    }

    fn lookup_inode(&self, directory: u64, name: &str) -> FilesResult<ProjectedInode> {
        self.port
            .lookup(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)
    }
}

impl FilesPort for ProjectionFilesPort {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: self.export_id,
            root: ROOT_INODE,
            dataset: self.dataset,
            write_batch_limit: Some(MAX_WRITE_GROUP_OPS),
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(false)?;
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        Ok(to_file_attributes(&node))
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        if name == "." {
            return self.getattr(directory).map(|a| a.inode);
        }
        if name == ".." {
            return self.parent(directory);
        }
        Ok(self.lookup_inode(directory, name)?.inode)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        Ok(node.parent_inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        let mut children = self
            .port
            .readdir(&self.projection_id, directory, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        children.sort_unstable_by_key(|n| n.inode);
        let filtered: Vec<ProjectedInode> = children
            .into_iter()
            .filter(|n| n.inode > after_cookie)
            .collect();
        let eof = filtered.len() <= capped;
        let entries = filtered
            .into_iter()
            .take(capped)
            .map(|n| DirEntry {
                cookie: n.inode,
                name: n.name,
                inode: n.inode,
            })
            .collect();
        Ok(DirPage { entries, eof })
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir_names limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        let mut children = self
            .port
            .readdir(&self.projection_id, directory, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        let filtered: Vec<ProjectedInode> = children
            .into_iter()
            .filter(|n| after_name.is_none_or(|c| n.name.as_str() > c))
            .collect();
        let eof = filtered.len() <= capped;
        let entries = filtered
            .into_iter()
            .take(capped)
            .map(|n| DirEntry {
                cookie: n.inode,
                name: n.name,
                inode: n.inode,
            })
            .collect();
        Ok(DirPage { entries, eof })
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        _exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.ensure_writable()?;
        let node = match kind {
            FileKind::File => self
                .port
                .create_overlay_file(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o644),
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?,
            FileKind::Directory => self
                .port
                .mkdir_overlay(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o755),
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?,
            FileKind::Symlink => {
                return Err(FilesError::invalid(
                    "symlinks are not supported in projected overlays",
                ));
            }
        };
        Ok(node.inode)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .unlink_overlay(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        _condition: EntryCondition,
    ) -> FilesResult<()> {
        self.remove(directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .rename_overlay(
                &self.projection_id,
                source_directory,
                source,
                target_directory,
                target,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)
    }

    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        _source_condition: EntryCondition,
        _target_condition: EntryCondition,
    ) -> FilesResult<()> {
        self.rename(source_directory, source, target_directory, target)
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.ensure_writable()?;
        if attributes.symlink_target.is_some() {
            return Err(FilesError::invalid("symlinks unsupported on projections"));
        }
        let cur = self.getattr(inode)?;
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
                            &self.principal,
                            &self.roles,
                        )
                        .map_err(map_proj_error)?;
                    pos += wrote;
                    rem -= wrote;
                }
            }
        }
        Ok(())
    }

    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        self.ensure_writable()?;
        let _ = self.getattr(inode)?;
        Ok(())
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        let _ = self.getattr(inode)?;
        Err(FilesError::invalid("not a symlink"))
    }

    fn link(&self, _inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        Err(FilesError::invalid("hard links unsupported on projections"))
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        let _ = self.getattr(inode)?;
        Ok(())
    }

    fn close(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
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
                &self.principal,
                &self.roles,
                &mut cursor,
            )
            .map_err(map_proj_error)?;
        Ok(read as usize)
    }

    fn read_version(
        &self,
        inode: u64,
        _generation: u64,
        _change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.read(inode, offset, output)
    }

    fn read_stream(
        &self,
        inode: u64,
        _version: Option<(u64, u64)>,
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
                &self.principal,
                &self.roles,
                output,
            )
            .map_err(map_proj_error)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.ensure_writable()?;
        let n = self
            .port
            .write_overlay(
                &self.projection_id,
                inode,
                offset,
                input,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)?;
        Ok(n as usize)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.ensure_writable()?;
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation {
            return Err(FilesError::Stale);
        }
        self.write(inode, offset, input)
    }

    fn replace_file(
        &self,
        _parent: u64,
        _name: &str,
        _condition: EntryCondition,
        _application_metadata: &[u8],
        _properties: Option<&[FileProperty]>,
        _input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        Err(FilesError::invalid(
            "replace_file unsupported on projections",
        ))
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let slices: Vec<WriteSlice<'_>> = ops
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        self.write_group_slices(&slices)
    }

    fn write_group_slices(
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
                .getattr(op.inode)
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
                    &self.principal,
                    &self.roles,
                )
                .map_err(|e| WriteGroupError::Failed {
                    error: map_proj_error(e),
                })?;
            counts.push(n as usize);
        }
        Ok(counts)
    }

    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        let _ = self.getattr(inode)?;
        Ok(Vec::new())
    }

    fn properties_patch(
        &self,
        _parent: u64,
        _name: &str,
        _condition: EntryCondition,
        _changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        Err(FilesError::invalid("properties unsupported on projections"))
    }

    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }

    fn tree_edit(
        &self,
        _request: &TreeEditRequest,
        _cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        Err(FilesError::invalid("tree_edit unsupported on projections"))
    }

    fn metadata_for_version(
        &self,
        _inode: u64,
        _generation: u64,
        _change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        Ok((None, Vec::new()))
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

fn derive_proj_export_id(projection_id: &ProjectionId) -> [u8; 16] {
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

pub(super) fn map_proj_error(error: Error) -> FilesError {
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
