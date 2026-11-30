#![forbid(unsafe_code)]
//! Thin Decorator enforcing [`QuarantineSet`] containment around [`FilesPort`] projections.

use crate::shield::QuarantineSet;
use contracts::{
    FileProperty,
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
        PropertyChange, TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
};
use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// Decorator wrapping any [`FilesPort`] (e.g. [`contracts::ProjectedFilesAdapter`]) with
/// wait-free [`QuarantineSet`] write/read containment checks for `principal`.
pub(super) struct QuarantineFilesDecorator<F> {
    inner: F,
    principal: String,
    quarantine: Arc<QuarantineSet>,
}

impl<F> QuarantineFilesDecorator<F> {
    pub(super) fn new(inner: F, principal: String, quarantine: Arc<QuarantineSet>) -> Self {
        Self {
            inner,
            principal,
            quarantine,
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
}

impl<F: FilesMetaPort> FilesMetaPort for QuarantineFilesDecorator<F> {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.inner.export_info()
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(false)?;
        self.inner.getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.ensure_not_quarantined(false)?;
        self.inner.lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.ensure_not_quarantined(false)?;
        self.inner.parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.ensure_not_quarantined(false)?;
        self.inner.readdir(directory, after_cookie, limit)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.ensure_not_quarantined(false)?;
        self.inner.readdir_names(directory, after_name, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.ensure_not_quarantined(true)?;
        self.inner
            .create(directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner.remove(directory, name)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner.remove_checked(directory, name, condition)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner
            .rename(source_directory, source, target_directory, target)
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
        self.ensure_not_quarantined(true)?;
        self.inner.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner.setattr(inode, attributes)
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.ensure_not_quarantined(false)?;
        self.inner.readlink(inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner.link(inode, directory, name)
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        self.ensure_not_quarantined(false)?;
        self.inner.open(inode)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.inner.close(inode)
    }
}

impl<F: FilesIoPort> FilesIoPort for QuarantineFilesDecorator<F> {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.ensure_not_quarantined(true)?;
        self.inner.commit(inode, offset, count)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        self.ensure_not_quarantined(false)?;
        self.inner.read(inode, offset, output)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.ensure_not_quarantined(false)?;
        self.inner
            .read_version(inode, generation, change, offset, output)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        self.ensure_not_quarantined(false)?;
        self.inner
            .read_stream(inode, version, offset, length, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.ensure_not_quarantined(true)?;
        self.inner.write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.ensure_not_quarantined(true)?;
        self.inner
            .write_checked(inode, generation, change, offset, input)
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(true)?;
        self.inner.replace_file(
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)
            .map_err(|error| WriteGroupError::Failed { error })?;
        self.inner.write_group(ops)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)
            .map_err(|error| WriteGroupError::Failed { error })?;
        self.inner.write_group_slices(ops)
    }
}

impl<F: FilesPropertyPort> FilesPropertyPort for QuarantineFilesDecorator<F> {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.ensure_not_quarantined(false)?;
        self.inner.properties_get(inode)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(true)?;
        self.inner
            .properties_patch(parent, name, condition, changes)
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        self.ensure_not_quarantined(false)?;
        self.inner.metadata_for_version(inode, generation, change)
    }
}

impl<F: FilesTreePort> FilesTreePort for QuarantineFilesDecorator<F> {
    fn tree_epoch(&self) -> FilesResult<u64> {
        self.ensure_not_quarantined(false)?;
        self.inner.tree_epoch()
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.ensure_not_quarantined(true)?;
        self.inner.tree_edit(request, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        BranchId,
        security_shield::QuarantinedPrincipal,
        unified_view::{
            CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedDirPage,
            ProjectedFilesAdapter, ProjectedInode, ProjectedInodeKind, ProjectionActor,
            ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope, ProjectionRef,
            ProjectionSource,
        },
    };
    use model::Error;
    use std::collections::BTreeMap;

    struct StubProjectionPort(BTreeMap<String, ProjectedInode>);

    impl StubProjectionPort {
        fn new() -> Self {
            let mut entries = BTreeMap::new();
            entries.insert(
                "doc.txt".into(),
                ProjectedInode {
                    inode: 2,
                    parent_inode: 1,
                    name: "doc.txt".into(),
                    full_path: "/doc.txt".into(),
                    kind: ProjectedInodeKind::File,
                    size_bytes: 5,
                    mode: 0o644,
                    mtime_secs: 1,
                    spans: Vec::new(),
                },
            );
            Self(entries)
        }
    }

    impl ProjectionPort for StubProjectionPort {
        fn create_projection(&self, _req: &CreateProjectionReq) -> model::Result<ProjectionRef> {
            Err(Error::InvalidArgument("unused"))
        }

        fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
            Ok(ProjectionRef {
                projection_id: id.clone(),
                export_path: "/proj/cow".into(),
                source: ProjectionSource::S3Bucket {
                    bucket: "b".into(),
                    prefix: "".into(),
                },
                mode: ProjectionMode::CowBranchOverlay {
                    branch_id: BranchId::parse("dev").unwrap(),
                },
                rbac: ProjectionRbacScope {
                    owner_principal: "mallory".into(),
                    allowed_principals: Vec::new(),
                    allow_read_roles: Vec::new(),
                    allow_write_roles: Vec::new(),
                    read_only_for_non_owners: true,
                },
                file_count: 1,
                dir_count: 1,
                total_bytes: 5,
                copied_bytes: 0,
                created_at_ms: 0,
            })
        }

        fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
            Ok(Vec::new())
        }

        fn delete_projection(&self, _req: &DeleteProjectionReq) -> model::Result<()> {
            Ok(())
        }

        fn getattr(
            &self,
            _id: &ProjectionId,
            inode: u64,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            if inode == 1 {
                return Ok(ProjectedInode {
                    inode: 1,
                    parent_inode: 1,
                    name: "/".into(),
                    full_path: "/".into(),
                    kind: ProjectedInodeKind::Directory,
                    size_bytes: 0,
                    mode: 0o755,
                    mtime_secs: 1,
                    spans: Vec::new(),
                });
            }
            self.0
                .values()
                .find(|n| n.inode == inode)
                .cloned()
                .ok_or(Error::NotFound)
        }

        fn lookup(
            &self,
            _id: &ProjectionId,
            parent: u64,
            name: &str,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            if parent != 1 {
                return Err(Error::NotFound);
            }
            self.0.get(name).cloned().ok_or(Error::NotFound)
        }

        fn readdir(
            &self,
            _id: &ProjectionId,
            _dir: u64,
            _p: &str,
            _r: &[String],
        ) -> model::Result<Vec<ProjectedInode>> {
            Ok(self.0.values().cloned().collect())
        }

        fn readdir_page(
            &self,
            _id: &ProjectionId,
            _dir: u64,
            after: Option<&str>,
            limit: usize,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedDirPage> {
            let entries: Vec<_> = self
                .0
                .iter()
                .filter(|(k, _)| after.is_none_or(|c| k.as_str() > c))
                .take(limit)
                .map(|(_, v)| v.clone())
                .collect();
            Ok(ProjectedDirPage { entries, eof: true })
        }

        fn read_range(
            &self,
            _id: &ProjectionId,
            _inode: u64,
            _offset: u64,
            _length: u64,
            _actor: ProjectionActor<'_>,
            out: &mut dyn Write,
        ) -> model::Result<u64> {
            out.write_all(b"hello")?;
            Ok(5)
        }

        fn write_overlay(
            &self,
            _id: &ProjectionId,
            _inode: u64,
            _offset: u64,
            data: &[u8],
            _actor: ProjectionActor<'_>,
        ) -> model::Result<u64> {
            Ok(data.len() as u64)
        }

        fn create_overlay_file(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _mode: u32,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(Error::Unauthorized)
        }

        fn mkdir_overlay(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _mode: u32,
            _p: &str,
            _r: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(Error::Unauthorized)
        }

        fn unlink_overlay(
            &self,
            _id: &ProjectionId,
            _parent: u64,
            _name: &str,
            _p: &str,
            _r: &[String],
        ) -> model::Result<()> {
            Err(Error::Unauthorized)
        }

        fn rename_overlay(
            &self,
            _id: &ProjectionId,
            _src_parent: u64,
            _src_name: &str,
            _dst_parent: u64,
            _dst_name: &str,
            _actor: ProjectionActor<'_>,
        ) -> model::Result<()> {
            Err(Error::Unauthorized)
        }
    }

    #[test]
    fn quarantine_decorator_blocks_writes_and_optional_reads() {
        let _ = MountProjectionSpec {
            projection_id: ProjectionId::parse("cow").unwrap(),
            export_path: "/proj/cow".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "mallory".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        };
        let port = Arc::new(StubProjectionPort::new());
        let adapter = ProjectedFilesAdapter::new(
            port,
            ProjectionId::parse("cow").unwrap(),
            "mallory",
            Vec::new(),
        )
        .with_cursor_paging(true);
        let quarantine = Arc::new(QuarantineSet::new());
        let decorator =
            QuarantineFilesDecorator::new(adapter, "mallory".into(), quarantine.clone());

        assert_eq!(decorator.write(2, 0, b"ok").unwrap(), 2);
        assert_eq!(decorator.readdir(1, 0, 8).unwrap().entries.len(), 1);

        quarantine
            .quarantine(QuarantinedPrincipal {
                principal_id: "mallory".into(),
                reason: "ransomware".into(),
                incident_id: "inc-1".into(),
                worm_lock_id: None,
                quarantined_at_ms: 1,
                quarantined_by: "engine".into(),
            })
            .unwrap();

        assert_eq!(decorator.write(2, 0, b"nope"), Err(FilesError::Permission));
        assert!(matches!(
            decorator.write_group(&[WriteOp {
                inode: 2,
                offset: 0,
                data: b"nope".to_vec(),
                precondition: None,
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission
            })
        ));
        assert!(decorator.getattr(2).is_ok());

        quarantine.set_block_reads(true);
        assert_eq!(decorator.getattr(2), Err(FilesError::Permission));
        assert_eq!(decorator.readdir(1, 0, 8), Err(FilesError::Permission));

        quarantine.unquarantine("mallory");
        assert_eq!(decorator.write(2, 0, b"ok").unwrap(), 2);
        assert!(decorator.getattr(2).is_ok());
    }
}
