#![forbid(unsafe_code)]
//! Gateway object operations backed by the same persistent inode tree as NFS.
pub mod branch;
mod branch_codec;
mod listing;
mod path;
mod read;
mod write;

pub use branch::{
    BranchedObjectService, MAX_INLINE_BRANCH_OBJECT_BYTES, ObjectBranchStore, ObjectBranchView,
    ScopedBranchObjects, SyncBlobPort, SyncNamespacePort, decode_branch_object_key,
    encode_branch_object_key, is_main_latest_selector,
};

use contracts::{
    BlobPort, NamespacePort, ObjectPublication, ObjectService,
    branch::BranchSelector,
    files::{FileAttributes, FileKind},
};
use filesystem::FileSystem;
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// One configured dataset backed by the exact filesystem instance exported through NFS.
pub struct FileObjects<M, B> {
    pub(crate) filesystem: Arc<FileSystem<M, B>>,
    pub(crate) dataset: DatasetId,
    pub(crate) export_id: [u8; 16],
    pub(crate) branch_store: Option<Arc<dyn ObjectBranchStore>>,
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub fn new(filesystem: Arc<FileSystem<M, B>>) -> Result<Self> {
        let dataset = filesystem.dataset_id();
        let export_id = filesystem.export_id().map_err(object_error)?;
        Ok(Self {
            filesystem,
            dataset,
            export_id,
            branch_store: None,
        })
    }

    /// Attach an [`ObjectBranchStore`] enabling zero-copy COW branch and `as_of` operations.
    pub fn with_branch_store(mut self, branch_store: Arc<dyn ObjectBranchStore>) -> Self {
        self.branch_store = Some(branch_store);
        self
    }

    pub fn branch_store(&self) -> Option<&Arc<dyn ObjectBranchStore>> {
        self.branch_store.as_ref()
    }

    pub fn dataset_id(&self) -> DatasetId {
        self.dataset
    }

    pub(crate) fn check_dataset(&self, dataset: DatasetId) -> Result<()> {
        if dataset != self.dataset {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(crate) fn reference(&self, attributes: &FileAttributes) -> FileReference {
        FileReference {
            export_id: self.export_id,
            inode: attributes.inode,
            generation: attributes.generation,
            change: attributes.change,
        }
    }

    pub(crate) fn describe(
        &self,
        key: &str,
        attributes: &FileAttributes,
        hash: Option<ChunkId>,
        metadata: Vec<u8>,
    ) -> Result<ObjectInfo> {
        ObjectInfo::from_file(
            self.dataset,
            key.to_owned(),
            self.reference(attributes),
            attributes.size,
            hash,
            metadata,
            u64::try_from(attributes.mtime.seconds).ok(),
        )
    }

    pub(crate) fn file_attributes(&self, key: &str) -> Result<FileAttributes> {
        let (parent, name) = self.resolve_parent(key, false)?;
        let inode = self.filesystem.lookup(parent, name).map_err(object_error)?;
        let attributes = self.filesystem.getattr(inode).map_err(object_error)?;
        if attributes.kind != FileKind::File {
            return Err(Error::NotFound);
        }
        Ok(attributes)
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static> ObjectService
    for FileObjects<M, B>
{
    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some(self.read_plan(dataset, key))
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        (object.dataset_id == self.dataset
            && matches!(object.reference, model::ObjectReference::File(_))
            && self.filesystem.has_verified_frames())
        .then_some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.check_dataset(dataset)?;
        crate::path::validate_key(key)?;
        if let Some((attributes, hash, metadata)) = self
            .filesystem
            .head_native_object(key)
            .map_err(object_error)?
        {
            return self.describe(key, &attributes, hash, metadata);
        }
        let attributes = self.file_attributes(key)?;
        let (hash, metadata) = self
            .filesystem
            .metadata_for_version(attributes.inode, attributes.generation, attributes.change)
            .map_err(object_error)?;
        self.describe(key, &attributes, hash, metadata)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.check_dataset(dataset)?;
        self.replace(key, input, condition, application_metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_dataset(object.dataset_id)?;
        self.read_object(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.check_dataset(dataset)?;
        self.delete(key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.check_dataset(dataset)?;
        self.list(prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.check_dataset(dataset)?;
        self.file_attributes(source)?;
        let (source_parent, source_name) = self.resolve_parent(source, false)?;
        let (target_parent, target_name) = self.resolve_parent(destination, true)?;
        self.filesystem
            .rename(source_parent, source_name, target_parent, target_name)
            .map_err(object_error)
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    fn branch_service(self: &Arc<Self>) -> Result<BranchedObjectService> {
        let store = self.branch_store.as_ref().ok_or_else(|| {
            Error::InvalidArgument("FileObjects has no ObjectBranchStore attached".into())
        })?;
        Ok(BranchedObjectService::new(
            Arc::clone(self) as Arc<dyn ObjectService>,
            Arc::clone(store),
        ))
    }

    pub fn head_object_branch(
        self: &Arc<Self>,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        if is_main_latest_selector(selector) {
            return self.head_object(dataset, key);
        }
        self.branch_service()?
            .head_object_branch(dataset, key, selector)
    }

    pub fn put_object_branch(
        self: &Arc<Self>,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        if is_main_latest_selector(selector) {
            return self.put_object(dataset, key, input, condition, application_metadata);
        }
        self.branch_service()?.put_object_branch(
            dataset,
            key,
            input,
            condition,
            application_metadata,
            selector,
        )
    }

    pub fn get_range_branch(
        self: &Arc<Self>,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        if is_main_latest_selector(selector) {
            return self.get_range(object, offset, length, output);
        }
        self.branch_service()?
            .get_range_branch(object, offset, length, output, selector)
    }

    pub fn delete_object_branch(
        self: &Arc<Self>,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        if is_main_latest_selector(selector) {
            return self.delete_object(dataset, key, condition);
        }
        self.branch_service()?
            .delete_object_branch(dataset, key, condition, selector)
    }

    pub fn list_objects_branch(
        self: &Arc<Self>,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectPage> {
        if is_main_latest_selector(selector) {
            return self.list_objects(dataset, prefix, after, limit);
        }
        self.branch_service()?
            .list_objects_branch(dataset, prefix, after, limit, selector)
    }
}

/// [`Error::Conflict`] detail for an object key whose path shape collides with
/// the shared filesystem namespace.
pub(crate) const PATH_CONFLICT_MESSAGE: &str =
    "shared object path conflicts with filesystem namespace";

/// Object-service policy layered on the single file-kind codec
/// (`From<filesystem::model::Error> for model::Error`, which encodes every kind
/// exactly as `contracts::files::FilesError` does): an object key whose path
/// shape collides with the shared namespace (a directory where an object is
/// addressed, or a file where a key prefix is addressed) is a conflict for
/// object clients rather than an invalid argument. Every other kind is
/// classified by the codec unchanged; in particular a stale inode is the
/// `FilesError::STALE_MESSAGE` conflict (409), as before the codec existed.
pub(crate) fn object_error(error: filesystem::model::Error) -> Error {
    match error {
        filesystem::model::Error::NotDirectory | filesystem::model::Error::IsDirectory => {
            Error::conflict(PATH_CONFLICT_MESSAGE)
        }
        error => error.into(),
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> ObjectPublication
    for FileObjects<M, B>
{
    fn lookup_publication(
        &self,
        request: &model::PublicationRequest,
    ) -> Result<Option<ObjectInfo>> {
        self.check_dataset(request.dataset_id)?;
        self.filesystem
            .lookup_object_publication(request)
            .map_err(object_error)
    }
    fn put_object_once(
        &self,
        request: &model::PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.check_dataset(request.dataset_id)?;
        if let Some(object) = self.lookup_publication(request)? {
            return Ok(object);
        }
        let (parent, name) = self.resolve_parent(&request.key, true)?;
        let condition = self.entry_condition(&request.key, request.condition)?;
        self.filesystem
            .replace_object_once(parent, name, input, condition, request)
            .map_err(object_error)
    }
}

#[cfg(test)]
mod object_error_tests {
    use super::*;
    use filesystem::model::Error as FsError;

    #[test]
    fn path_shape_collisions_are_conflicts_and_the_rest_use_the_authority() {
        for shape in [FsError::NotDirectory, FsError::IsDirectory] {
            assert!(matches!(
                object_error(shape),
                Error::Conflict(message) if message == PATH_CONFLICT_MESSAGE
            ));
        }
        assert!(matches!(object_error(FsError::NotFound), Error::NotFound));
        assert!(matches!(
            object_error(FsError::Stale),
            Error::Conflict(message) if message == contracts::files::FilesError::STALE_MESSAGE
        ));
        assert_eq!(object_error(FsError::Stale).http_status(), 409);
        assert!(matches!(
            object_error(FsError::Resource),
            Error::ResourceExhausted(_)
        ));
        assert!(matches!(
            object_error(FsError::Storage(Error::OutcomeUnknown("lost".into()))),
            Error::OutcomeUnknown(_)
        ));
    }
}
