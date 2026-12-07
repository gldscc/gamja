#![forbid(unsafe_code)]
//! `FilesPort` decorator enforcing [`AgentQuotaRuntime`] hard limits and usage accounting.

use super::{AgentQuotaRuntime, QuotaCountingReader, signed_delta};
use contracts::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError, FilesIoPort,
        FilesMetaPort, FilesPort, FilesPropertyPort, FilesResult, FilesTreePort, TreeEditKind,
        TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
};
use model::{DatasetId, Error};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, atomic::AtomicBool},
};

/// [`FilesPort`] wrapper enforcing tenant/volume byte quotas and rate limits on live file writes,
/// streaming replacements, extensions, and crediting freed bytes on truncations and unlinks.
pub struct QuotaFilesPort {
    dataset: DatasetId,
    inner: Arc<dyn FilesPort>,
    quota: Arc<AgentQuotaRuntime>,
}

impl QuotaFilesPort {
    pub fn new(
        dataset: DatasetId,
        inner: Arc<dyn FilesPort>,
        quota: Arc<AgentQuotaRuntime>,
    ) -> Self {
        Self {
            dataset,
            inner,
            quota,
        }
    }

    fn lookup_file_size(&self, directory: u64, name: &str, has_scopes: bool) -> u64 {
        if !has_scopes && self.quota.tracked_dataset_bytes(self.dataset) == 0 {
            return 0;
        }
        let Ok(inode) = self.inner.lookup(directory, name) else {
            return 0;
        };
        let Ok(attrs) = self.inner.getattr(inode) else {
            return 0;
        };
        if attrs.kind == FileKind::File {
            attrs.size
        } else {
            0
        }
    }

    fn lookup_unlinked_file_size(&self, directory: u64, name: &str, has_scopes: bool) -> u64 {
        if !has_scopes && self.quota.tracked_dataset_bytes(self.dataset) == 0 {
            return 0;
        }
        let Ok(inode) = self.inner.lookup(directory, name) else {
            return 0;
        };
        let Ok(attrs) = self.inner.getattr(inode) else {
            return 0;
        };
        if attrs.kind == FileKind::File && attrs.nlink <= 1 {
            attrs.size
        } else {
            0
        }
    }

    fn current_inode_size(&self, inode: u64, has_scopes: bool) -> u64 {
        if !has_scopes && self.quota.tracked_dataset_bytes(self.dataset) == 0 {
            return 0;
        }
        self.inner.getattr(inode).map_or(0, |a| a.size)
    }

    fn map_quota_err(err: Error) -> FilesError {
        match err {
            Error::ResourceExhausted(_) => FilesError::NoSpace,
            other => FilesError::from(other),
        }
    }

    fn admit_single_write(
        &self,
        inode: u64,
        offset: u64,
        len: usize,
        do_write: impl FnOnce() -> FilesResult<usize>,
    ) -> FilesResult<usize> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let old_size = self.current_inode_size(inode, !scopes.is_empty());
        let projected_end = offset.saturating_add(len as u64);
        let growth = projected_end.saturating_sub(old_size);
        let warn = self
            .quota
            .admit_known_write(self.dataset, &scopes, growth, len as u64)
            .map_err(Self::map_quota_err)?;
        let written = do_write()?;
        let actual_end = offset.saturating_add(written as u64);
        let actual_growth = actual_end.saturating_sub(old_size);
        if actual_growth > 0 || warn {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(actual_growth, 0), warn);
        }
        Ok(written)
    }
}

impl FilesMetaPort for QuotaFilesPort {
    contracts::delegate_files_meta_port!(self => self.inner;
        namespace_read,
        handle,
        link,
    );

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let init_size = attributes.size.unwrap_or(0);
        let warn = self
            .quota
            .admit_known_write(self.dataset, &scopes, init_size, init_size)
            .map_err(Self::map_quota_err)?;
        let inode = self
            .inner
            .create(directory, name, kind, attributes, exclusive_verifier)?;
        if init_size > 0 || warn {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(init_size, 0), warn);
        }
        Ok(inode)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = self.lookup_unlinked_file_size(directory, name, !scopes.is_empty());
        self.inner.remove(directory, name)?;
        if freed > 0 {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(0, freed), false);
        }
        Ok(())
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = self.lookup_unlinked_file_size(directory, name, !scopes.is_empty());
        self.inner.remove_checked(directory, name, condition)?;
        if freed > 0 {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(0, freed), false);
        }
        Ok(())
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = if source_directory == target_directory && source == target {
            0
        } else {
            self.lookup_unlinked_file_size(target_directory, target, !scopes.is_empty())
        };
        self.inner
            .rename(source_directory, source, target_directory, target)?;
        if freed > 0 {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(0, freed), false);
        }
        Ok(())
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
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = if source_directory == target_directory && source == target {
            0
        } else {
            self.lookup_unlinked_file_size(target_directory, target, !scopes.is_empty())
        };
        self.inner.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )?;
        if freed > 0 {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(0, freed), false);
        }
        Ok(())
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        let Some(new_size) = attributes.size else {
            return self.inner.setattr(inode, attributes);
        };
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let old_size = self.current_inode_size(inode, !scopes.is_empty());
        let growth = new_size.saturating_sub(old_size);
        let warn = if growth > 0 {
            self.quota
                .admit_known_write(self.dataset, &scopes, growth, growth)
                .map_err(Self::map_quota_err)?
        } else {
            false
        };
        self.inner.setattr(inode, attributes)?;
        let delta = signed_delta(new_size, old_size);
        if delta != 0 || warn {
            self.quota.record_delta(self.dataset, &scopes, delta, warn);
        }
        Ok(())
    }
}

impl FilesIoPort for QuotaFilesPort {
    contracts::delegate_files_io_port!(self => self.inner;
        read_io,
        commit,
    );

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.admit_single_write(inode, offset, input.len(), || {
            self.inner.write(inode, offset, input)
        })
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.admit_single_write(inode, offset, input.len(), || {
            self.inner
                .write_checked(inode, generation, change, offset, input)
        })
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
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let prev_size = self.lookup_unlinked_file_size(parent, name, !scopes.is_empty());
        if scopes.is_empty() {
            let attrs = self.inner.replace_file(
                parent,
                name,
                condition,
                application_metadata,
                properties,
                input,
            )?;
            self.quota
                .record_dataset_delta(self.dataset, signed_delta(attrs.size, prev_size));
            return Ok(attrs);
        }
        let max_bytes = self
            .quota
            .begin_streaming_write(self.dataset, &scopes, prev_size)
            .map_err(Self::map_quota_err)?;
        let mut reader = QuotaCountingReader::new(input, &self.quota, &scopes, max_bytes);
        match self.inner.replace_file(
            parent,
            name,
            condition,
            application_metadata,
            properties,
            &mut reader,
        ) {
            Ok(attrs) => {
                let delta = signed_delta(attrs.size, prev_size);
                self.quota.record_delta(self.dataset, &scopes, delta, false);
                Ok(attrs)
            }
            Err(err) => {
                if let Some(quota_err) = reader.take_exceeded() {
                    return Err(Self::map_quota_err(quota_err));
                }
                Err(err)
            }
        }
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
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let track = !scopes.is_empty() || self.quota.tracked_dataset_bytes(self.dataset) > 0;
        let mut base_sizes: BTreeMap<u64, u64> = BTreeMap::new();
        let mut max_ends: BTreeMap<u64, u64> = BTreeMap::new();
        let mut total_io = 0u64;
        for op in ops {
            total_io = total_io.saturating_add(op.data.len() as u64);
            let old = *base_sizes
                .entry(op.inode)
                .or_insert_with(|| self.current_inode_size(op.inode, track));
            let end = op.offset.saturating_add(op.data.len() as u64);
            let entry = max_ends.entry(op.inode).or_insert(old);
            if end > *entry {
                *entry = end;
            }
        }
        let projected_growth = max_ends.iter().fold(0u64, |acc, (inode, end)| {
            let old = base_sizes.get(inode).copied().unwrap_or(0);
            acc.saturating_add(end.saturating_sub(old))
        });
        let first_inode = ops.first().map_or(0, |op| op.inode);
        let warn = self
            .quota
            .admit_known_write(self.dataset, &scopes, projected_growth, total_io)
            .map_err(|err| WriteGroupError::rejected(first_inode, Self::map_quota_err(err)))?;

        let counts = self.inner.write_group_slices(ops)?;
        let mut actual_ends: BTreeMap<u64, u64> = BTreeMap::new();
        for (op, &written) in ops.iter().zip(counts.iter()) {
            let old = base_sizes.get(&op.inode).copied().unwrap_or(0);
            let end = op.offset.saturating_add(written as u64);
            let entry = actual_ends.entry(op.inode).or_insert(old);
            if end > *entry {
                *entry = end;
            }
        }
        let actual_growth = actual_ends.iter().fold(0u64, |acc, (inode, end)| {
            let old = base_sizes.get(inode).copied().unwrap_or(0);
            acc.saturating_add(end.saturating_sub(old))
        });
        if actual_growth > 0 || warn {
            self.quota
                .record_delta(self.dataset, &scopes, signed_delta(actual_growth, 0), warn);
        }
        Ok(counts)
    }
}

impl FilesPropertyPort for QuotaFilesPort {
    contracts::delegate_files_property_port!(self => self.inner; all);
}

impl FilesTreePort for QuotaFilesPort {
    contracts::delegate_files_tree_port!(self => self.inner; tree_epoch);

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let prev_target = self.lookup_unlinked_file_size(
            request.target.parent,
            &request.target.name,
            !scopes.is_empty(),
        );
        let copy_bytes = if matches!(request.kind, TreeEditKind::CopyTree) {
            self.lookup_file_size(
                request.source.parent,
                &request.source.name,
                !scopes.is_empty(),
            )
        } else {
            0
        };
        let net_add = copy_bytes.saturating_sub(prev_target);
        let warn = if matches!(request.kind, TreeEditKind::CopyTree) && !scopes.is_empty() {
            self.quota
                .admit_known_write(self.dataset, &scopes, net_add, copy_bytes)
                .map_err(Self::map_quota_err)?
        } else {
            false
        };
        let attrs = self.inner.tree_edit(request, cancel)?;
        let delta = match request.kind {
            TreeEditKind::CopyTree => signed_delta(attrs.size, prev_target),
            TreeEditKind::MoveTree => signed_delta(0, prev_target),
            TreeEditKind::CopyDirectoryProperties => 0,
        };
        if delta != 0 || warn {
            self.quota.record_delta(self.dataset, &scopes, delta, warn);
        }
        Ok(attrs)
    }
}
