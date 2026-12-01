use crate::client::{
    AgentPool, FilesClient,
    pool::{CachedClient, resolve_cached},
};
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
    PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
};
use model::DatasetId;
use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

/// Live hot-swapping `FilesPort` backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledFilesClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) dataset: Option<DatasetId>,
    pub(in crate::client) cached: CachedClient<FilesClient>,
}

impl PooledFilesClient {
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        self.pool.pooled_files(Some(dataset))
    }

    fn current(&self) -> FilesResult<Arc<FilesClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.files_client(self.dataset)
        })
        .map_err(FilesError::from)
    }
}

impl FilesMetaPort for PooledFilesClient {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.current()?.export_info()
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.current()?.getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.current()?.lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.current()?.parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.current()?.readdir(directory, after_cookie, limit)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.current()?.readdir_names(directory, after_name, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.current()?
            .create(directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.current()?.remove(directory, name)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.current()?.remove_checked(directory, name, condition)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.current()?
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
        self.current()?.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.current()?.setattr(inode, attributes)
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.current()?.readlink(inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.current()?.link(inode, directory, name)
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        self.current()?.open(inode)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.current()?.close(inode)
    }
}

impl FilesIoPort for PooledFilesClient {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.current()?.commit(inode, offset, count)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        self.current()?.read(inode, offset, output)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.current()?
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
        self.current()?
            .read_stream(inode, version, offset, length, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.current()?.write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.current()?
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
        self.current()?.replace_file(
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let client = self
            .current()
            .map_err(|error| WriteGroupError::Failed { error })?;
        client.write_group(ops)
    }
}

impl FilesPropertyPort for PooledFilesClient {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.current()?.properties_get(inode)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.current()?
            .properties_patch(parent, name, condition, changes)
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        self.current()?
            .metadata_for_version(inode, generation, change)
    }
}

impl FilesTreePort for PooledFilesClient {
    fn tree_epoch(&self) -> FilesResult<u64> {
        self.current()?.tree_epoch()
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.current()?.tree_edit(request, cancel)
    }
}
