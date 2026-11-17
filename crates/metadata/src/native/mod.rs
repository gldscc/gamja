//! Trusted embedded-owner publication. No cross-service transaction or durability shortcut.
use crate::{MetadataStore, error::*, format::*};
use model::*;

pub enum NativeCommit {
    Published(CommittedObject),
    /// Nothing was published; the caller may durably reserve/skip this identity and retry.
    OperationCollision(OperationId),
}
struct Target<'a> {
    owner: [u8; 16],
    dataset: DatasetId,
    key: &'a str,
    condition: ObjectCondition,
    metadata: &'a [u8],
}
impl MetadataStore {
    /// Atomically publish an ordinary object with a locally prepared COMMITTED Blob stage.
    /// `prepare` is trusted embedded code: it must stage matching payload/index/manifest and an
    /// irreversible COMMITTED Blob identity in this exact uncommitted native transaction.
    /// It must never commit, acquire another writer, perform client I/O, or encode/compress.
    pub fn commit_native_object(
        &self,
        owner: [u8; 16],
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        self.commit_native_checked(
            Target {
                owner,
                dataset,
                key,
                condition,
                metadata,
            },
            None,
            prepare,
        )
    }

    /// Trusted native clone participant; source identity is checked under this writer.
    pub fn commit_native_clone(
        &self,
        owner: [u8; 16],
        source: &ObjectInfo,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        if source.key == key {
            return Err(Error::InvalidArgument("clone source and target are equal"));
        }
        self.commit_native_checked(
            Target {
                owner,
                dataset: source.dataset_id,
                key,
                condition,
                metadata,
            },
            Some(source),
            prepare,
        )
    }
    fn commit_native_checked(
        &self,
        target: Target<'_>,
        source: Option<&ObjectInfo>,
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        let Target {
            owner,
            dataset,
            key,
            condition,
            metadata,
        } = target;
        validate_application_metadata(metadata)?;
        let encoded = object_key(dataset, key)?;
        if key.is_empty() {
            return Err(Error::InvalidArgument("object key is empty"));
        }
        let store = self.database.raw_store().ok_or(Error::InvalidArgument(
            "atomic publication requires native metadata",
        ))?;
        if store.id() != owner {
            return Err(Error::InvalidArgument(
                "atomic participants belong to different native pools",
            ));
        }
        let tx = self.database.begin_write().map_err(backend)?;
        if let Some(source) = source {
            let source_key = object_key(dataset, &source.key)?;
            let objects = tx.open_table(OBJECTS).map_err(backend)?;
            let value = objects
                .get(source_key.as_slice())
                .map_err(backend)?
                .ok_or_else(|| conflict("clone source disappeared"))?;
            decode_object(value.value(), dataset, &source.key)?;
            let record = OperationRecord::decode(value.value())?;
            let actual =
                ObjectInfo::from_blob(record.committed_object()?, record.application_metadata)?;
            if &actual != source {
                return Err(conflict("clone source version or receipt changed"));
            }
        }
        let current = {
            let objects = tx.open_table(OBJECTS).map_err(backend)?;
            objects
                .get(encoded.as_slice())
                .map_err(backend)?
                .map(|v| decode_object(v.value(), dataset, key))
                .transpose()?
        };
        match condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing if current.is_some() => return Err(conflict("object exists")),
            ObjectCondition::Missing => {}
            ObjectCondition::Version(expected) => {
                let current = current
                    .as_ref()
                    .ok_or_else(|| conflict("object no longer exists"))?;
                if ObjectInfo::from_blob(current.clone(), Vec::new())?.version != expected {
                    return Err(conflict("object version changed"));
                }
            }
        }
        let previous = current.map_or(0, |object| object.generation);
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| conflict("namespace generation exhausted"))?;
        let receipt = prepare(&tx)?;
        if receipt.dataset_id != dataset {
            return Err(Error::Corruption(
                "atomic Blob returned another dataset".into(),
            ));
        }
        let operation = operation_key(dataset, receipt.operation_id);
        {
            let operations = tx.open_table(OPERATIONS).map_err(backend)?;
            if let Some(value) = operations.get(operation.as_slice()).map_err(backend)? {
                decode_operation(value.value(), dataset, receipt.operation_id)?;
                return Ok(NativeCommit::OperationCollision(receipt.operation_id));
            }
        }
        let request = UploadRequest {
            dataset_id: dataset,
            operation_id: receipt.operation_id,
            key: key.to_owned(),
            expected_generation: previous,
        };
        request.validate()?;
        let record = OperationRecord {
            request,
            outcome: Outcome::Committed {
                generation,
                receipt,
            },
            application_metadata: metadata.to_vec(),
        };
        let object = record.committed_object()?;
        let bytes = record.encode();
        tx.open_table(OPERATIONS)
            .map_err(backend)?
            .insert(operation.as_slice(), bytes.as_slice())
            .map_err(backend)?;
        tx.open_table(OBJECTS)
            .map_err(backend)?
            .insert(encoded.as_slice(), bytes.as_slice())
            .map_err(backend)?;
        // No outbox message: Blob's terminal decision is already in the very same atomic root.
        tx.commit().map_err(unknown_commit)?;
        Ok(NativeCommit::Published(object))
    }
}
