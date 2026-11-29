//! `FilesPort` adapter over `contracts::unified_view::ProjectionPort` for `gamja-gw-nfs`.

mod dir;
mod io;

pub(super) use io::map_proj_error;

use crate::shield::QuarantineSet;
use contracts::{
    FileProperty,
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesExportInfo, FilesPort, FilesResult, MAX_WRITE_GROUP_OPS, PropertyChange,
        TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
    unified_view::{ProjectedInode, ProjectionId, ProjectionPort, ProjectionRef},
};
use dir::CookieCursorCache;
use io::derive_proj_export_id;
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex, atomic::AtomicBool},
};

const ROOT_INODE: u64 = 1;

/// Synchronous [`FilesPort`] bridge over `Arc<dyn ProjectionPort>` scoped to `(principal, roles)`.
pub(super) struct ProjectionFilesPort {
    port: Arc<dyn ProjectionPort>,
    projection_id: ProjectionId,
    principal: String,
    roles: Vec<String>,
    quarantine: Arc<QuarantineSet>,
    export_id: [u8; 16],
    dataset: u64,
    cursor_cache: Mutex<CookieCursorCache>,
}

impl ProjectionFilesPort {
    pub(super) fn new(
        port: Arc<dyn ProjectionPort>,
        projection_id: ProjectionId,
        principal: String,
        roles: Vec<String>,
        quarantine: Arc<QuarantineSet>,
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
            cursor_cache: Mutex::new(CookieCursorCache::default()),
        }
    }

    fn ensure_not_quarantined(&self, is_write: bool) -> FilesResult<()> {
        if self.quarantine.is_quarantined(&self.principal)
            && (is_write || self.quarantine.block_reads())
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
        self.io_getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.dir_lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.dir_parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.dir_readdir(directory, after_cookie, limit)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.dir_readdir_names(directory, after_name, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        _exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.dir_create(directory, name, kind, attributes)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.dir_remove(directory, name)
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
        self.dir_rename(source_directory, source, target_directory, target)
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
        self.io_setattr(inode, attributes)
    }

    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        self.io_commit(inode)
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
        self.io_read(inode, offset, output)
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
        self.io_read_stream(inode, offset, length, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.io_write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.io_write_checked(inode, generation, offset, input)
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
        self.io_write_group(ops)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        self.io_write_group_slices(ops)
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

#[cfg(test)]
mod tests;
