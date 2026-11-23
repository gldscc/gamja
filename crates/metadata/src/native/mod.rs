//! Trusted embedded-owner publication. No cross-service transaction or durability shortcut.
use crate::{MetadataStore, error::*, format::*};
use model::*;

pub enum NativeCommit {
    Published(CommittedObject),
    /// Nothing was published; the caller may durably reserve/skip this identity and retry.
    OperationCollision(OperationId),
}
pub struct NativeObjectTarget<'a> {
    pub dataset: DatasetId,
    pub key: &'a str,
    pub condition: ObjectCondition,
    pub metadata: &'a [u8],
}

#[derive(Default)]
pub struct NativeCheckpointObservation {
    pub writer_ns: u64,
    pub commit_ns: u64,
    pub budget: Option<(volume::budget::WriteCost, volume::budget::WriteCost)>,
}

impl MetadataStore {
    /// Registry cost once per checkpoint, plus the namespace and receipt row cost.
    pub fn checkpoint_object_cost(
        &self,
        object: &ObjectInfo,
    ) -> Result<(volume::budget::WriteCost, volume::budget::WriteCost)> {
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(corrupt("checkpoint object must refer to a native Blob"));
        };
        let value =
            OperationRecord::committed_len(object.key.len(), object.application_metadata.len());
        let (objects, object_row) = self.database.native_checked_insert_cost(
            OBJECTS,
            object_key(object.dataset_id, &object.key)?.len(),
            value,
        )?;
        let (operations, operation_row) = self.database.native_checked_insert_cost(
            OPERATIONS,
            operation_key(object.dataset_id, receipt.operation_id).len(),
            value,
        )?;
        Ok((objects + operations, object_row + operation_row))
    }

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
            owner,
            NativeObjectTarget {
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
            owner,
            NativeObjectTarget {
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
        owner: [u8; 16],
        target: NativeObjectTarget<'_>,
        source: Option<&ObjectInfo>,
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        let encoded = target.encoded_key()?;
        self.check_native_owner(owner)?;
        let tx = self.database.begin_write().map_err(backend)?;
        if let Some(source) = source {
            let dataset = target.dataset;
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
        let previous = target.previous_generation(&tx, &encoded)?;
        let receipt = prepare(&tx)?;
        let result = target.publish_in(&tx, &encoded, previous, receipt)?;
        if matches!(result, NativeCommit::Published(_)) {
            tx.commit().map_err(unknown_commit)?;
        }
        Ok(result)
    }

    /// Publish independent objects and their prepared payloads behind one durable root.
    pub fn commit_native_pair(
        &self,
        owner: [u8; 16],
        [first, second]: [NativeObjectTarget<'_>; 2],
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<[PreparedReceipt; 2]>,
    ) -> Result<[CommittedObject; 2]> {
        if first.condition != ObjectCondition::Any
            || second.condition != ObjectCondition::Any
            || (first.dataset == second.dataset && first.key == second.key)
        {
            return Err(Error::InvalidArgument(
                "native pair needs independent unconditional objects",
            ));
        }
        let first_key = first.encoded_key()?;
        let second_key = second.encoded_key()?;
        self.check_native_owner(owner)?;
        let tx = self.database.begin_write().map_err(backend)?;
        let first_previous = first.previous_generation(&tx, &first_key)?;
        let second_previous = second.previous_generation(&tx, &second_key)?;
        let [first_receipt, second_receipt] = prepare(&tx)?;
        let NativeCommit::Published(first) =
            first.publish_in(&tx, &first_key, first_previous, first_receipt)?
        else {
            return Err(conflict("native pair operation identity collided"));
        };
        let NativeCommit::Published(second) =
            second.publish_in(&tx, &second_key, second_previous, second_receipt)?
        else {
            return Err(conflict("native pair operation identity collided"));
        };
        // The caller may retry known pre-commit failures. Never replay a failed commit here.
        tx.commit()
            .map_err(|error| Error::OutcomeUnknown(error.to_string()))?;
        Ok([first, second])
    }

    /// Project an authorized journal prefix and its cut into the same durable root.
    pub fn checkpoint_native_objects(
        &self,
        owner: [u8; 16],
        objects: &[&ObjectInfo],
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
        checkpoint: &dyn Fn(&mut volume::Transaction<'_>) -> Result<()>,
        observation: Option<&mut NativeCheckpointObservation>,
    ) -> Result<()> {
        self.checkpoint_native_objects_inner(owner, objects, prepare, checkpoint, None, observation)
    }

    /// Stage both namespace prefixes before one durable raw transaction commit.
    pub fn checkpoint_native_objects_with_files(
        &self,
        owner: [u8; 16],
        objects: &[&ObjectInfo],
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
        checkpoint: &dyn Fn(&mut volume::Transaction<'_>) -> Result<()>,
        files: &dyn for<'tx> Fn(volume::Transaction<'tx>) -> Result<volume::Transaction<'tx>>,
    ) -> Result<()> {
        self.checkpoint_native_objects_inner(owner, objects, prepare, checkpoint, Some(files), None)
    }

    fn checkpoint_native_objects_inner(
        &self,
        owner: [u8; 16],
        objects: &[&ObjectInfo],
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
        checkpoint: &dyn Fn(&mut volume::Transaction<'_>) -> Result<()>,
        files: Option<
            &dyn for<'tx> Fn(volume::Transaction<'tx>) -> Result<volume::Transaction<'tx>>,
        >,
        mut observation: Option<&mut NativeCheckpointObservation>,
    ) -> Result<()> {
        self.check_native_owner(owner)?;
        let tx = self.database.begin_write().map_err(backend)?;
        if let Some(observation) = observation.as_deref_mut() {
            observation.writer_ns = model::io::trace::monotonic_ns();
        }
        self.stage_native_objects_in(&tx, objects, prepare)?;
        tx.with_native(checkpoint)?;
        if let Some(files) = files {
            return files(tx.into_staged_native()?)?
                .commit()
                .map(|_| ())
                .map_err(unknown_commit);
        }
        if let Some(observation) = observation {
            observation.budget = tx.native_commit_budget().ok();
            observation.commit_ns = model::io::trace::monotonic_ns();
        }
        tx.commit().map_err(unknown_commit)
    }

    /// Materialize already-approved objects in the shared checkpoint writer.
    pub fn stage_native_objects<'store>(
        &self,
        raw: volume::Transaction<'store>,
        objects: &[&ObjectInfo],
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
    ) -> Result<volume::Transaction<'store>> {
        let tx = self.database.adopt_native_write(raw)?;
        self.stage_native_objects_in(&tx, objects, prepare)?;
        tx.into_staged_native()
    }

    fn stage_native_objects_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        objects: &[&ObjectInfo],
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
    ) -> Result<()> {
        let receipts = tx.with_native(prepare)?;
        if objects.len() != receipts.len() {
            return Err(Error::Corruption("checkpoint receipt count differs".into()));
        }
        for (object, receipt) in objects.iter().zip(receipts) {
            if object.reference != ObjectReference::Blob(receipt.clone()) {
                return Err(Error::Corruption(
                    "checkpoint changed an acknowledged receipt".into(),
                ));
            }
            let target = NativeObjectTarget {
                dataset: object.dataset_id,
                key: &object.key,
                condition: ObjectCondition::Any,
                metadata: &object.application_metadata,
            };
            let encoded = target.encoded_key()?;
            let previous = target.previous_generation(tx, &encoded)?;
            if previous.checked_add(1) != Some(object.generation) {
                return Err(Error::Corruption(
                    "checkpoint changed an acknowledged generation".into(),
                ));
            }
            if !matches!(
                target.publish_in(tx, &encoded, previous, receipt)?,
                NativeCommit::Published(_)
            ) {
                return Err(Error::Corruption(
                    "checkpoint has an occupied operation identity".into(),
                ));
            }
        }
        Ok(())
    }

    fn check_native_owner(&self, owner: [u8; 16]) -> Result<()> {
        let store = self.database.raw_store().ok_or(Error::InvalidArgument(
            "atomic publication requires native metadata",
        ))?;
        if store.id() != owner {
            return Err(Error::InvalidArgument(
                "atomic participants belong to different native pools",
            ));
        }
        Ok(())
    }
}

impl NativeObjectTarget<'_> {
    fn encoded_key(&self) -> Result<Vec<u8>> {
        validate_application_metadata(self.metadata)?;
        if self.key.is_empty() {
            return Err(Error::InvalidArgument("object key is empty"));
        }
        object_key(self.dataset, self.key)
    }

    fn previous_generation(&self, tx: &kv::WriteTransaction<'_>, encoded: &[u8]) -> Result<u64> {
        let current = {
            let objects = tx.open_table(OBJECTS).map_err(backend)?;
            objects
                .get(encoded)
                .map_err(backend)?
                .map(|v| decode_object(v.value(), self.dataset, self.key))
                .transpose()?
        };
        match self.condition {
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
        if previous == u64::MAX {
            return Err(conflict("namespace generation exhausted"));
        }
        Ok(previous)
    }

    fn publish_in(
        self,
        tx: &kv::WriteTransaction<'_>,
        encoded: &[u8],
        previous: u64,
        receipt: PreparedReceipt,
    ) -> Result<NativeCommit> {
        let Self {
            dataset,
            key,
            metadata,
            ..
        } = self;
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| conflict("namespace generation exhausted"))?;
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
            .insert(encoded, bytes.as_slice())
            .map_err(backend)?;
        // No outbox message: Blob's terminal decision is already in the very same atomic root.
        Ok(NativeCommit::Published(object))
    }
}
