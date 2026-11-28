#![forbid(unsafe_code)]
//! [`FilesPort`] implementation for [`ProjectedFilesAdapter`].

use super::{
    ProjectedFilesAdapter, ROOT_INODE, STREAM_CHUNK_BYTES,
    helpers::{map_proj_error, to_file_attributes},
};
use contracts::{
    FileProperty,
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesExportInfo, FilesPort, FilesResult, MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS,
        PropertyChange, TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
    unified_view::{ProjectedInode, ProjectedInodeKind},
};
use std::{
    io::{Cursor, Read, Write},
    sync::atomic::AtomicBool,
};

impl FilesPort for ProjectedFilesAdapter {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: self.export_id,
            root: ROOT_INODE,
            dataset: self.dataset,
            write_batch_limit: Some(MAX_WRITE_GROUP_OPS),
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        Ok(to_file_attributes(&node))
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        if name == "." {
            return self.getattr(directory).map(|attrs| attrs.inode);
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
        children.sort_unstable_by_key(|node| node.inode);
        let filtered: Vec<ProjectedInode> = children
            .into_iter()
            .filter(|node| node.inode > after_cookie)
            .collect();
        let eof = filtered.len() <= capped;
        let entries = filtered
            .into_iter()
            .take(capped)
            .map(|node| DirEntry {
                cookie: node.inode,
                name: node.name,
                inode: node.inode,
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
            .filter(|node| after_name.is_none_or(|cursor| node.name.as_str() > cursor))
            .collect();
        let eof = filtered.len() <= capped;
        let entries = filtered
            .into_iter()
            .take(capped)
            .map(|node| DirEntry {
                cookie: node.inode,
                name: node.name,
                inode: node.inode,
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
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        if matches!(condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        self.verify_entry_condition(directory, name, condition)?;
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
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        if matches!(source_condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        self.verify_entry_condition(source_directory, source, source_condition)?;
        self.verify_entry_condition(target_directory, target, target_condition)?;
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

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.ensure_writable()?;
        if attributes.symlink_target.is_some() {
            return Err(FilesError::invalid(
                "symlinks are not supported in projected overlays",
            ));
        }
        let cur = self.getattr(inode)?;
        if let Some(target_size) = attributes.size {
            if cur.kind != FileKind::File {
                return Err(FilesError::IsDirectory);
            }
            if target_size < cur.size {
                return Err(FilesError::invalid(
                    "shrinking truncate is not supported in projected overlays",
                ));
            }
            if target_size > cur.size {
                let mut pos = cur.size;
                let mut remaining = target_size - cur.size;
                let zeros = vec![0u8; STREAM_CHUNK_BYTES.min(remaining as usize)];
                while remaining > 0 {
                    let take = remaining.min(zeros.len() as u64) as usize;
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
                    pos = pos
                        .checked_add(wrote)
                        .ok_or_else(|| FilesError::invalid("projected size overflow"))?;
                    remaining -= wrote;
                }
            }
        }
        Ok(())
    }

    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        self.ensure_writable()?;
        let attrs = self.getattr(inode)?;
        if attrs.kind != FileKind::File {
            return Err(FilesError::IsDirectory);
        }
        Ok(())
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        let _ = self.getattr(inode)?;
        Err(FilesError::invalid("projected inode is not a symlink"))
    }

    fn link(&self, inode: u64, _directory: u64, _name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        let _ = self.getattr(inode)?;
        Err(FilesError::invalid(
            "hard links are not supported in projected overlays",
        ))
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        let _ = self.getattr(inode)?;
        Ok(())
    }

    fn close(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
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
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation || attrs.change != change {
            return Err(FilesError::Conflict {
                message: "projected inode version changed".into(),
            });
        }
        self.read(inode, offset, output)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        if let Some((generation, change)) = version {
            let attrs = self.getattr(inode)?;
            if attrs.generation != generation || attrs.change != change {
                return Err(FilesError::Conflict {
                    message: "projected inode version changed".into(),
                });
            }
        }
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
        let written = self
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
        Ok(written as usize)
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
        parent: u64,
        name: &str,
        condition: EntryCondition,
        _application_metadata: &[u8],
        _properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        self.verify_entry_condition(parent, name, condition)?;
        match self.lookup_inode(parent, name) {
            Ok(existing) => {
                if existing.kind != ProjectedInodeKind::File {
                    return Err(FilesError::IsDirectory);
                }
                self.port
                    .unlink_overlay(
                        &self.projection_id,
                        parent,
                        name,
                        &self.principal,
                        &self.roles,
                    )
                    .map_err(map_proj_error)?;
            }
            Err(FilesError::NotFound) => {}
            Err(err) => return Err(err),
        }
        let created = self
            .port
            .create_overlay_file(
                &self.projection_id,
                parent,
                name,
                0o644,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut offset = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let wrote = self
                .port
                .write_overlay(
                    &self.projection_id,
                    created.inode,
                    offset,
                    &buf[..n],
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?;
            offset = offset
                .checked_add(wrote)
                .ok_or_else(|| FilesError::invalid("projected file size overflow"))?;
        }
        self.getattr(created.inode)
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
            } else if attrs.kind == FileKind::Directory {
                return Err(WriteGroupError::Rejected {
                    inode: op.inode,
                    error: FilesError::IsDirectory,
                });
            }
        }
        let mut written = Vec::with_capacity(ops.len());
        for op in ops {
            let count = self
                .port
                .write_overlay(
                    &self.projection_id,
                    op.inode,
                    op.offset,
                    op.data,
                    &self.principal,
                    &self.roles,
                )
                .map_err(|err| WriteGroupError::Failed {
                    error: map_proj_error(err),
                })?;
            written.push(count as usize);
        }
        Ok(written)
    }

    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        let _ = self.getattr(inode)?;
        Ok(Vec::new())
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        _condition: EntryCondition,
        _changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        let _ = self.lookup_inode(parent, name)?;
        Err(FilesError::invalid(
            "extended properties are not supported on projected overlays",
        ))
    }

    fn tree_epoch(&self) -> FilesResult<u64> {
        let _ = self
            .port
            .getattr(
                &self.projection_id,
                ROOT_INODE,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)?;
        Ok(1)
    }

    fn tree_edit(
        &self,
        _request: &TreeEditRequest,
        _cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        Err(FilesError::invalid(
            "tree_edit is not supported on projected overlays",
        ))
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation || attrs.change != change {
            return Err(FilesError::Conflict {
                message: "projected inode version changed".into(),
            });
        }
        Ok((None, Vec::new()))
    }
}
