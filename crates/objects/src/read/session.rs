use super::*;
use contracts::ObjectService;
use contracts::shard::{ReadBody, ReadReply};
use model::DatasetId;

struct Body<M: NamespacePort, B: BlobPort> {
    objects: FileObjects<M, B>,
    reference: FileReference,
    size: u64,
    _memory: Option<Box<dyn Send>>,
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(crate) fn read_plan(&self, dataset: DatasetId, key: &str) -> Result<ReadReply> {
        self.check_dataset(dataset)?;
        crate::path::validate_key(key)?;
        if let Some(pinned) = self.filesystem.pin_object(key).map_err(object_error)? {
            return Ok(ReadReply {
                object: self.describe(key, &pinned.attributes, pinned.hash, pinned.metadata)?,
                body: pinned.body,
            });
        }
        let memory = self
            .filesystem
            .reserve_read_plan(std::mem::size_of::<Body<M, B>>())
            .map_err(object_error)?;
        let object = self.head_object(dataset, key)?;
        let ObjectReference::File(reference) = &object.reference else {
            return Err(Error::Corruption(
                "file owner returned another reference".into(),
            ));
        };
        let body = Box::new(Body {
            objects: FileObjects {
                filesystem: self.filesystem.clone(),
                dataset: self.dataset,
                export_id: self.export_id,
                branch_store: self.branch_store.clone(),
            },
            reference: reference.clone(),
            size: object.size,
            _memory: memory,
        });
        Ok(ReadReply { object, body })
    }
}

impl<M: NamespacePort, B: BlobPort> Body<M, B> {
    fn range(&self, offset: u64, length: u64) -> Result<()> {
        if offset.checked_add(length).is_none_or(|end| end > self.size) {
            return Err(Error::InvalidArgument(
                "read exceeds selected file version".into(),
            ));
        }
        Ok(())
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static> ReadBody
    for Body<M, B>
{
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.range(offset, length)?;
        self.objects
            .filesystem
            .open_inode(self.reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.objects.filesystem,
            inode: self.reference.inode,
        };
        // Existing per-block version checks reject mutation instead of mixing versions.
        self.objects
            .copy_open(&self.reference, offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.objects.filesystem.has_verified_frames()
    }

    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range(offset, length)?;
        self.objects
            .filesystem
            .open_inode(self.reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.objects.filesystem,
            inode: self.reference.inode,
        };
        if self
            .objects
            .filesystem
            .read_version_base_frames(
                filesystem::VersionBaseFramesRequest {
                    inode: self.reference.inode,
                    generation: self.reference.generation,
                    change: self.reference.change,
                    size: self.size,
                    offset,
                    length,
                },
                sink,
            )
            .map_err(object_error)?
        {
            return Ok(());
        }
        self.objects.copy_open(
            &self.reference,
            offset,
            length,
            &mut contracts::frames::CopyWriter(sink),
        )
    }
}
