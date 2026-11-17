use crate::MetadataStore;
use crate::{error::*, format::*};
use contracts::{MAX_DECISION_BATCH, MetadataPort};
use kv::Durability;
use model::*;
use std::ops::Bound;
impl MetadataPort for MetadataStore {
    fn decision_outbox(&self) -> Option<&dyn contracts::DecisionOutbox> {
        self.outbox_enabled.then_some(self)
    }

    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        request.validate()?;
        let key = operation_key(request.dataset_id, request.operation_id);
        let mut transaction = self.database.begin_write().map_err(backend)?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(backend)?;
        {
            let mut table = transaction.open_table(OPERATIONS).map_err(backend)?;
            let existing = table
                .get(key.as_slice())
                .map_err(backend)?
                .map(|value| {
                    decode_operation(value.value(), request.dataset_id, request.operation_id)
                })
                .transpose()?;
            if let Some(record) = existing {
                record.check_request(request)?;
                if matches!(record.outcome, Outcome::Aborted) {
                    return Err(conflict("operation was already aborted"));
                }
                crate::outbox::admit_upload(&transaction, request, self.outbox_enabled)?;
                return Ok(());
            }
            crate::outbox::admit_upload(&transaction, request, self.outbox_enabled)?;
            let bytes = OperationRecord::pending(request.clone()).encode();
            table
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(backend)?;
        }
        transaction.commit().map_err(unknown_commit)
    }

    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        self.commit_object_record(request, receipt, ObjectCondition::Any, &[])
    }

    fn abort_upload(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationDecision> {
        let key = operation_key(dataset, operation);
        let mut transaction = self.database.begin_write().map_err(backend)?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(backend)?;
        let decision;
        {
            let mut table = transaction.open_table(OPERATIONS).map_err(backend)?;
            let mut record = {
                let value = table
                    .get(key.as_slice())
                    .map_err(backend)?
                    .ok_or(Error::NotFound)?;
                decode_operation(value.value(), dataset, operation)?
            };
            if !matches!(record.outcome, Outcome::Pending) {
                let decision = record.decision()?;
                crate::outbox::enqueue(&transaction, &record, self.outbox_enabled)?;
                drop(table);
                transaction.commit().map_err(unknown_commit)?;
                return Ok(decision);
            }
            record.outcome = Outcome::Aborted;
            crate::outbox::enqueue(&transaction, &record, self.outbox_enabled)?;
            let bytes = record.encode();
            table
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(backend)?;
            decision = record.decision()?;
        }
        transaction.commit().map_err(unknown_commit)?;
        Ok(decision)
    }

    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        let transaction = self.database.begin_read().map_err(backend)?;
        let table = transaction.open_table(OPERATIONS).map_err(backend)?;
        let key = operation_key(dataset, operation);
        let value = table
            .get(key.as_slice())
            .map_err(backend)?
            .ok_or(Error::NotFound)?;
        decode_operation(value.value(), dataset, operation)?.decision()
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        let namespace_key = object_key(dataset, key)?;
        let transaction = self.database.begin_read().map_err(backend)?;
        let table = transaction.open_table(OBJECTS).map_err(backend)?;
        let value = table
            .get(namespace_key.as_slice())
            .map_err(backend)?
            .ok_or(Error::NotFound)?;
        decode_object(value.value(), dataset, key)
    }

    fn scan_decisions(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "decision batch must contain 1..=128 entries",
            ));
        }
        let transaction = self.database.begin_read().map_err(backend)?;
        let table = transaction.open_table(OPERATIONS).map_err(backend)?;
        let encoded_cursor = after.map(|(dataset, operation)| operation_key(dataset, operation));
        let start = encoded_cursor
            .as_ref()
            .map_or(Bound::Unbounded, |key| Bound::Excluded(key.as_slice()));
        let mut result = Vec::with_capacity(limit);
        for entry in table
            .range::<&[u8]>((start, Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (key, value) = entry.map_err(backend)?;
            let (dataset, operation) = decode_operation_key(key.value())?;
            result.push(decode_operation(value.value(), dataset, operation)?.decision()?);
        }
        Ok(result)
    }
}

impl MetadataStore {
    pub(crate) fn commit_object_record(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<CommittedObject> {
        request.validate()?;
        validate_application_metadata(metadata)?;
        if receipt.dataset_id != request.dataset_id || receipt.operation_id != request.operation_id
        {
            return Err(Error::InvalidArgument(
                "receipt does not belong to this operation",
            ));
        }
        let key = operation_key(request.dataset_id, request.operation_id);
        let namespace_key = object_key(request.dataset_id, &request.key)?;
        let mut transaction = self.database.begin_write().map_err(backend)?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(backend)?;
        let committed;
        {
            let mut operations = transaction.open_table(OPERATIONS).map_err(backend)?;
            let mut record = {
                let value = operations
                    .get(key.as_slice())
                    .map_err(backend)?
                    .ok_or(Error::NotFound)?;
                decode_operation(value.value(), request.dataset_id, request.operation_id)?
            };
            record.check_request(request)?;
            match &record.outcome {
                Outcome::Committed {
                    receipt: existing, ..
                } => {
                    if existing != receipt || record.application_metadata != metadata {
                        return Err(conflict("operation was committed with different content"));
                    }
                    let object = record.committed_object()?;
                    crate::outbox::enqueue(&transaction, &record, self.outbox_enabled)?;
                    drop(operations);
                    transaction.commit().map_err(unknown_commit)?;
                    return Ok(object);
                }
                Outcome::Aborted => return Err(conflict("operation was already aborted")),
                Outcome::Pending => {}
            }
            let mut objects = transaction.open_table(OBJECTS).map_err(backend)?;
            let current = objects
                .get(namespace_key.as_slice())
                .map_err(backend)?
                .map(|value| decode_object(value.value(), request.dataset_id, &request.key))
                .transpose()?;
            match condition {
                ObjectCondition::Any => {}
                ObjectCondition::Missing => {
                    if current.is_some() {
                        return Err(conflict("object exists"));
                    }
                }
                ObjectCondition::Version(expected) => {
                    let current = current
                        .as_ref()
                        .ok_or_else(|| conflict("object no longer exists"))?;
                    if ObjectInfo::from_blob(current.clone(), Vec::new())?.version != expected {
                        return Err(conflict("object version changed"));
                    }
                }
            }
            let current_generation = current.map_or(0, |object| object.generation);
            if current_generation != request.expected_generation {
                return Err(conflict("namespace generation changed"));
            }
            let generation = current_generation
                .checked_add(1)
                .ok_or_else(|| conflict("namespace generation exhausted"))?;
            record.outcome = Outcome::Committed {
                generation,
                receipt: receipt.clone(),
            };
            record.application_metadata = metadata.to_vec();
            crate::outbox::enqueue(&transaction, &record, self.outbox_enabled)?;
            let bytes = record.encode();
            objects
                .insert(namespace_key.as_slice(), bytes.as_slice())
                .map_err(backend)?;
            operations
                .insert(key.as_slice(), bytes.as_slice())
                .map_err(backend)?;
            committed = record.committed_object()?;
        }
        transaction.commit().map_err(unknown_commit)?;
        Ok(committed)
    }
}
