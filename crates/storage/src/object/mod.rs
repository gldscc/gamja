use crate::Storage;
use contracts::{BlobPort, NamespacePort, ObjectPublication, ObjectService};
use model::*;
use std::io::{Read, Write};

fn checked_range_receipt(
    object: &ObjectInfo,
    offset: u64,
    length: u64,
) -> Result<&PreparedReceipt> {
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::InvalidArgument(
            "object reference belongs to another backend",
        ));
    };
    if object.dataset_id != receipt.dataset_id
        || object.size != receipt.logical_bytes
        || object.content_hash != Some(receipt.content_hash)
    {
        return Err(Error::Corruption("invalid object reference".into()));
    }
    if offset
        .checked_add(length)
        .is_none_or(|end| end > object.size)
    {
        return Err(Error::InvalidArgument("read range exceeds object"));
    }
    Ok(receipt)
}

impl<M, B> ObjectService for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        if !matches!(object.reference, ObjectReference::Blob(_)) {
            return None;
        }
        self.blob
            .verified_frames()
            .map(|_| self as &dyn contracts::frames::VerifiedFrameSource)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.metadata
            .publication_metadata()
            .map(|_| self as &dyn ObjectPublication)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let object = self.head(dataset, key)?;
        let metadata = self
            .metadata
            .object_metadata(dataset, object.receipt.operation_id)?;
        ObjectInfo::from_blob(object, metadata)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        validate_application_metadata(metadata)?;
        let current = match self.head_object(dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        match condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing => {
                if current.is_some() {
                    return Err(Error::Conflict("object exists".into()));
                }
            }
            ObjectCondition::Version(version) => {
                if current
                    .as_ref()
                    .is_none_or(|object| object.version != version)
                {
                    return Err(Error::Conflict("object version changed".into()));
                }
            }
        }
        let request = UploadRequest {
            dataset_id: dataset,
            operation_id: self.metadata.allocate_operation(dataset)?,
            key: key.to_owned(),
            expected_generation: current.map_or(0, |object| object.generation),
        };
        let outcome = self.upload_committing(&request, input, |receipt| {
            self.metadata
                .commit_object(&request, receipt, condition, metadata)
        });
        let outcome =
            match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    // This operation ID is private to this call, unlike explicit upload().
                    // Never abort an uncertain publication or reverse a terminal decision.
                    if !matches!(error, Error::OutcomeUnknown(_)) {
                        match self.decision(dataset, request.operation_id) {
                            Ok(OperationDecision::Pending(ref pending)) if pending == &request => {
                                self.abort(dataset, request.operation_id)?;
                            }
                            Ok(_) | Err(Error::NotFound) => {}
                            Err(_) => return Err(Error::OutcomeUnknown(
                                "private upload cleanup decision unavailable; recovery required"
                                    .into(),
                            )),
                        }
                    }
                    return Err(error);
                }
            };
        ObjectInfo::from_blob(outcome.object, metadata.to_vec())
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = checked_range_receipt(object, offset, length)?;
        self.blob.read_range(receipt, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.metadata.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let page = self.metadata.list_objects(dataset, prefix, after, limit)?;
        let mut objects = Vec::with_capacity(page.objects.len());
        for object in page.objects {
            let metadata = self
                .metadata
                .object_metadata(dataset, object.receipt.operation_id)?;
            objects.push(ObjectInfo::from_blob(object, metadata)?);
        }
        Ok(ObjectPage {
            objects,
            next_cursor: page.next_cursor,
        })
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.metadata.rename_object(dataset, source, target)
    }
}

impl<M, B> contracts::frames::VerifiedFrameSource for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let receipt = checked_range_receipt(object, offset, length)?;
        self.blob
            .verified_frames()
            .ok_or(Error::InvalidArgument("verified Blob source unavailable"))?
            .read_range_frames(receipt, offset, length, sink)
    }
}

impl<M, B> ObjectPublication for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.metadata
            .publication_metadata()
            .ok_or(Error::InvalidArgument("publication ledger unavailable"))?
            .lookup_publication(request)
    }
    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let publication = self
            .metadata
            .publication_metadata()
            .ok_or(Error::InvalidArgument("publication ledger unavailable"))?;
        if let Some(object) = publication.lookup_publication(request)? {
            return Ok(object);
        }
        let upload = publication.reserve_publication(request)?;
        // Check again after reservation: another writer may already have completed this identity.
        if let Some(object) = publication.lookup_publication(request)? {
            return Ok(object);
        }
        let outcome = self.upload_committing(&upload, input, |receipt| {
            publication.commit_publication(request, &upload, receipt)
        })?;
        ObjectInfo::from_blob(outcome.object, request.application_metadata.clone())
    }
}
