#![forbid(unsafe_code)]
//! Thin Decorator enforcing [`QuarantineSet`] containment around [`FilesPort`] exports
//! (standard NFSv4 shares, root exports, and `/proj/<id>` projections).

use contracts::{
    FileProperty, QuarantineSet,
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
        FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
        PropertyChange, TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
};
use gateway_kit::security::SecuritySyncTracker;
use model::DatasetId;
use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// Default gateway-wide NFS principal checked against [`QuarantineSet`] on standard shares.
pub const DEFAULT_NFS_PRINCIPAL: &str = "nfs:default";

/// Root-export NFS principal checked against [`QuarantineSet`] when `root_dataset` is configured.
pub const ROOT_NFS_PRINCIPAL: &str = "nfs:root";

/// Build the deduplicated candidate principal list enforced on a regular NFSv4 share or root export.
pub(crate) fn share_principals(
    gateway_principal: Option<&str>,
    projection_principal: Option<&str>,
    dataset: DatasetId,
    share_name: Option<&str>,
    is_root: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(6);
    push_unique(&mut out, DEFAULT_NFS_PRINCIPAL);
    push_unique(&mut out, &format!("nfs:dataset:{}", dataset.0));
    if is_root {
        push_unique(&mut out, ROOT_NFS_PRINCIPAL);
    }
    if let Some(name) = share_name {
        push_unique(&mut out, &format!("nfs:share:{name}"));
    }
    if let Some(p) = gateway_principal {
        push_unique(&mut out, p);
    }
    if let Some(p) = projection_principal {
        push_unique(&mut out, p);
    }
    out
}

fn push_unique(out: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_owned());
    }
}

/// Decorator wrapping any [`FilesPort`] with wait-free [`QuarantineSet`] write/read containment
/// checks returning [`FilesError::Permission`] (`NFS4ERR_PERM`) for quarantined principals.
pub(crate) struct QuarantineFilesDecorator<F> {
    inner: F,
    principals: Vec<String>,
    quarantine: Arc<QuarantineSet>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl<F> QuarantineFilesDecorator<F> {
    pub(crate) fn new(inner: F, principal: String, quarantine: Arc<QuarantineSet>) -> Self {
        Self::for_principals(inner, vec![principal], quarantine)
    }

    pub(crate) fn for_principals(
        inner: F,
        principals: Vec<String>,
        quarantine: Arc<QuarantineSet>,
    ) -> Self {
        let mut deduped = Vec::with_capacity(principals.len());
        for p in principals {
            push_unique(&mut deduped, &p);
        }
        Self {
            inner,
            principals: deduped,
            quarantine,
            sync_tracker: None,
        }
    }

    pub(crate) fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    fn ensure_not_quarantined(&self, is_write: bool) -> FilesResult<()> {
        if self
            .sync_tracker
            .as_ref()
            .is_some_and(|t| t.is_stale_configured(model::time::now_ms()))
        {
            return Err(FilesError::Permission);
        }
        if (is_write || self.quarantine.block_reads())
            && self
                .principals
                .iter()
                .any(|p| self.quarantine.is_quarantined(p))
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

    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.ensure_not_quarantined(false)?;
        self.inner.readdir_plus(directory, after_cookie, limit)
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
    use crate::projection::state::tests::StubProjectionPort;
    use contracts::{
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
        unified_view::{ProjectedFilesAdapter, ProjectionId},
    };

    fn quarantine_record(principal: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: principal.into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-1".into(),
            quarantined_at_ms: 1,
            quarantined_by: "engine".into(),
        }
    }

    #[test]
    fn quarantine_decorator_blocks_writes_and_optional_reads() {
        let adapter = ProjectedFilesAdapter::new(
            Arc::new(StubProjectionPort::with_doc("mallory")),
            ProjectionId::parse("cow").unwrap(),
            "mallory",
            vec![],
        )
        .with_cursor_paging(true);
        let q = Arc::new(QuarantineSet::new());
        let d = QuarantineFilesDecorator::new(adapter, "mallory".into(), q.clone());

        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        assert_eq!(d.readdir(1, 0, 8).unwrap().entries.len(), 1);

        q.quarantine(quarantine_record("mallory")).unwrap();
        assert_eq!(d.write(2, 0, b"nope"), Err(FilesError::Permission));
        assert!(matches!(
            d.write_group(&[WriteOp {
                inode: 2,
                offset: 0,
                data: b"nope".to_vec(),
                precondition: None
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission
            })
        ));
        assert!(d.getattr(2).is_ok());

        q.set_block_reads(true);
        assert_eq!(d.getattr(2), Err(FilesError::Permission));
        assert_eq!(d.readdir(1, 0, 8), Err(FilesError::Permission));
        assert_eq!(d.readdir_plus(1, 0, 8), Err(FilesError::Permission));

        q.unquarantine("mallory");
        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        assert!(d.getattr(2).is_ok());
    }

    #[test]
    fn multi_principal_decorator_blocks_any_matching_share_principal() {
        let adapter = ProjectedFilesAdapter::new(
            Arc::new(StubProjectionPort::with_doc("alice")),
            ProjectionId::parse("cow").unwrap(),
            "alice",
            vec![],
        )
        .with_cursor_paging(true);
        let q = Arc::new(QuarantineSet::new());
        let principals = share_principals(
            Some("user:ops"),
            Some("alice"),
            DatasetId(20),
            Some("finance"),
            true,
        );
        let d = QuarantineFilesDecorator::for_principals(adapter, principals, q.clone());

        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        for candidate in [
            DEFAULT_NFS_PRINCIPAL,
            ROOT_NFS_PRINCIPAL,
            "nfs:dataset:20",
            "nfs:share:finance",
            "user:ops",
            "alice",
        ] {
            q.quarantine(quarantine_record(candidate)).unwrap();
            assert_eq!(d.write(2, 0, b"nope"), Err(FilesError::Permission));
            q.unquarantine(candidate);
            assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        }
    }
}
