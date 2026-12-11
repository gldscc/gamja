use crate::client::{
    AgentPool, FilesClient,
    pool::{CachedClient, resolve_cached},
};
use contracts::files::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult, FilesTreePort,
    NameDirPage, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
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
    delegate_pooled! {
        fn export_info(&self) -> FilesResult<FilesExportInfo>;
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes>;
        fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64>;
        fn parent(&self, inode: u64) -> FilesResult<u64>;
        fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage>;
        fn readdir_plus(
            &self,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> FilesResult<DirPage>;
        fn readdir_names(
            &self,
            directory: u64,
            after_name: Option<&str>,
            limit: usize,
        ) -> FilesResult<NameDirPage>;
        fn create(
            &self,
            directory: u64,
            name: &str,
            kind: FileKind,
            attributes: &FileSetAttributes,
            exclusive_verifier: Option<[u8; 8]>,
        ) -> FilesResult<u64>;
        fn remove(&self, directory: u64, name: &str) -> FilesResult<()>;
        fn remove_checked(
            &self,
            directory: u64,
            name: &str,
            condition: EntryCondition,
        ) -> FilesResult<()>;
        fn rename(
            &self,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
        ) -> FilesResult<()>;
        fn rename_checked(
            &self,
            source_directory: u64,
            source: &str,
            target_directory: u64,
            target: &str,
            source_condition: EntryCondition,
            target_condition: EntryCondition,
        ) -> FilesResult<()>;
        fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()>;
        fn readlink(&self, inode: u64) -> FilesResult<String>;
        fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
        fn open(&self, inode: u64) -> FilesResult<()>;
        fn close(&self, inode: u64) -> FilesResult<()>;
    }
}

impl FilesIoPort for PooledFilesClient {
    delegate_pooled! {
        fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()>;
        fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize>;
        fn read_version(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            output: &mut [u8],
        ) -> FilesResult<usize>;
        fn read_stream(
            &self,
            inode: u64,
            version: Option<(u64, u64)>,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> FilesResult<u64>;
        fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize>;
        fn write_checked(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
            offset: u64,
            input: &[u8],
        ) -> FilesResult<usize>;
        fn replace_file(
            &self,
            parent: u64,
            name: &str,
            condition: EntryCondition,
            application_metadata: &[u8],
            properties: Option<&[FileProperty]>,
            input: &mut dyn Read,
        ) -> FilesResult<FileAttributes>;
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let client = self
            .current()
            .map_err(|error| WriteGroupError::Failed { error })?;
        client.write_group(ops)
    }
}

impl FilesPropertyPort for PooledFilesClient {
    delegate_pooled! {
        fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>>;
        fn properties_patch(
            &self,
            parent: u64,
            name: &str,
            condition: EntryCondition,
            changes: &[PropertyChange],
        ) -> FilesResult<FileAttributes>;
        fn metadata_for_version(
            &self,
            inode: u64,
            generation: u64,
            change: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>;
    }
}

impl FilesTreePort for PooledFilesClient {
    delegate_pooled! {
        fn tree_epoch(&self) -> FilesResult<u64>;
        fn tree_edit(
            &self,
            request: &TreeEditRequest,
            cancel: &AtomicBool,
        ) -> FilesResult<FileAttributes>;
    }
}
