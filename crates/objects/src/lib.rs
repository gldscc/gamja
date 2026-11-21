//! Gateway object operations backed by the same persistent inode tree as NFS.
mod listing;
mod path;
mod read;
mod write;

use contracts::{BlobPort, NamespacePort, ObjectPublication, ObjectService};
use filesystem::{
    FileSystem,
    model::{Attributes, Kind},
};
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
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub fn new(filesystem: Arc<FileSystem<M, B>>) -> Result<Self> {
        let dataset = filesystem.dataset_id();
        let export_id = filesystem.export_id().map_err(map_error)?;
        Ok(Self {
            filesystem,
            dataset,
            export_id,
        })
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

    pub(crate) fn reference(&self, attributes: &Attributes) -> FileReference {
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
        attributes: &Attributes,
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

    pub(crate) fn file_attributes(&self, key: &str) -> Result<Attributes> {
        let (parent, name) = self.resolve_parent(key, false)?;
        let inode = self.filesystem.lookup(parent, name).map_err(map_error)?;
        let attributes = self.filesystem.getattr(inode).map_err(map_error)?;
        if attributes.kind != Kind::File {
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
        if let Some((attributes, hash, metadata)) =
            self.filesystem.head_native_object(key).map_err(map_error)?
        {
            return self.describe(key, &attributes, hash, metadata);
        }
        let attributes = self.file_attributes(key)?;
        let (hash, metadata) = self
            .filesystem
            .metadata_for_version(attributes.inode, attributes.generation, attributes.change)
            .map_err(map_error)?;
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
            .map_err(map_error)
    }
}

pub(crate) fn map_error(error: filesystem::model::Error) -> Error {
    use filesystem::model::Error as FsError;
    match error {
        FsError::Conflict => Error::Conflict("filesystem namespace version changed".to_owned()),
        FsError::NotFound => Error::NotFound,
        FsError::Stale => Error::Conflict("filesystem version changed".to_owned()),
        FsError::Exists | FsError::NotDirectory | FsError::IsDirectory | FsError::NotEmpty => {
            Error::Conflict("shared object path conflicts with filesystem namespace".to_owned())
        }
        FsError::Invalid => Error::InvalidArgument("invalid shared filesystem operation"),
        FsError::Permission => Error::InvalidArgument("filesystem operation is not permitted"),
        FsError::Resource => Error::ResourceExhausted("filesystem resources exhausted".to_owned()),
        FsError::Storage(error) => error,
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
            .map_err(map_error)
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
            .map_err(map_error)
    }
}
