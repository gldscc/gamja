use crate::MetadataStore;
use crate::format::*;
use contracts::{MAX_DECISION_BATCH, MetadataPort};
use model::*;
use std::ops::Bound;
impl MetadataPort for MetadataStore {
    fn decision_outbox(&self) -> Option<&dyn contracts::DecisionOutbox> {
        Some(self)
    }

    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        request.validate()?;
        let key = operation_key(request.dataset_id, request.operation_id);
        let transaction = self.database.begin_write()?;
        {
            let mut table = transaction.open_table(OPERATIONS)?;
            let existing = table
                .get(key.as_slice())?
                .map(|value| {
                    decode_operation(value.value(), request.dataset_id, request.operation_id)
                })
                .transpose()?;
            if let Some(record) = existing {
                record.check_request(request)?;
                if matches!(record.outcome, Outcome::Aborted) {
                    return Err(Error::conflict("operation was already aborted"));
                }
                crate::outbox::admit_upload(&self.outbox_len, &transaction, request)?;
                return Ok(());
            }
            crate::outbox::admit_upload(&self.outbox_len, &transaction, request)?;
            let bytes = OperationRecord::pending(request.clone()).encode()?;
            table.insert(key.as_slice(), bytes.as_slice())?;
        }
        transaction.commit()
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
        let transaction = self.database.begin_write()?;
        let decision;
        {
            let mut table = transaction.open_table(OPERATIONS)?;
            let mut record = {
                let value = table.get(key.as_slice())?.ok_or(Error::NotFound)?;
                decode_operation(value.value(), dataset, operation)?
            };
            if !matches!(record.outcome, Outcome::Pending) {
                let decision = record.decision()?;
                crate::outbox::enqueue(&self.outbox_len, &transaction, &record)?;
                drop(table);
                transaction.commit()?;
                return Ok(decision);
            }
            record.outcome = Outcome::Aborted;
            crate::outbox::enqueue(&self.outbox_len, &transaction, &record)?;
            let bytes = record.encode()?;
            table.insert(key.as_slice(), bytes.as_slice())?;
            decision = record.decision()?;
        }
        transaction.commit()?;
        Ok(decision)
    }

    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(OPERATIONS)?;
        let key = operation_key(dataset, operation);
        let value = table.get(key.as_slice())?.ok_or(Error::NotFound)?;
        decode_operation(value.value(), dataset, operation)?.decision()
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        let namespace_key = object_key(dataset, key)?;
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(OBJECTS)?;
        let value = table
            .get(namespace_key.as_slice())?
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
                "decision batch must contain 1..=128 entries".into(),
            ));
        }
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(OPERATIONS)?;
        let encoded_cursor = after.map(|(dataset, operation)| operation_key(dataset, operation));
        let start = encoded_cursor
            .as_ref()
            .map_or(Bound::Unbounded, |key| Bound::Excluded(key.as_slice()));
        let mut result = Vec::with_capacity(limit);
        for entry in table.range::<&[u8]>((start, Bound::Unbounded))?.take(limit) {
            let (key, value) = entry?;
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
        let transaction = self.database.begin_write_for(request.dataset_id.0)?;
        let committed =
            self.commit_object_record_in(&transaction, request, receipt, condition, metadata)?;
        transaction.commit()?;
        Ok(committed)
    }

    pub(crate) fn commit_object_record_in(
        &self,
        transaction: &kv::WriteTransaction<'_>,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<CommittedObject> {
        request.validate()?;
        validate_meta(metadata)?;
        if receipt.dataset_id != request.dataset_id || receipt.operation_id != request.operation_id
        {
            return Err(Error::InvalidArgument(
                "receipt does not belong to this operation".into(),
            ));
        }
        let key = operation_key(request.dataset_id, request.operation_id);
        let namespace_key = object_key(request.dataset_id, &request.key)?;
        let mut operations = transaction.open_table(OPERATIONS)?;
        let mut record = {
            let value = operations.get(key.as_slice())?.ok_or(Error::NotFound)?;
            decode_operation(value.value(), request.dataset_id, request.operation_id)?
        };
        record.check_request(request)?;
        match &record.outcome {
            Outcome::Committed {
                receipt: existing, ..
            } => {
                if existing != receipt || record.application_metadata != metadata {
                    return Err(Error::conflict(
                        "operation was committed with different content",
                    ));
                }
                let object = record.committed_object()?;
                crate::outbox::enqueue(&self.outbox_len, transaction, &record)?;
                return Ok(object);
            }
            Outcome::Aborted => return Err(Error::conflict("operation was already aborted")),
            Outcome::Pending => {}
        }
        let mut objects = transaction.open_table(OBJECTS)?;
        let current = objects
            .get(namespace_key.as_slice())?
            .map(|value| decode_object(value.value(), request.dataset_id, &request.key))
            .transpose()?;
        match condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing => {
                if current.is_some() {
                    return Err(Error::conflict("object exists"));
                }
            }
            ObjectCondition::Version(expected) => {
                let current = current
                    .as_ref()
                    .ok_or_else(|| Error::conflict("object no longer exists"))?;
                if ObjectInfo::from_blob(current.clone(), Vec::new())?.version != expected {
                    return Err(Error::conflict("object version changed"));
                }
            }
        }
        let current_generation = current.map_or(0, |object| object.generation);
        if current_generation != request.expected_generation {
            return Err(Error::conflict("namespace generation changed"));
        }
        let generation = current_generation
            .checked_add(1)
            .ok_or_else(|| Error::conflict("namespace generation exhausted"))?;
        record.outcome = Outcome::Committed {
            generation,
            receipt: receipt.clone(),
        };
        record.application_metadata = metadata.to_vec();
        crate::outbox::enqueue(&self.outbox_len, transaction, &record)?;
        let bytes = record.encode()?;
        objects.insert(namespace_key.as_slice(), bytes.as_slice())?;
        operations.insert(key.as_slice(), bytes.as_slice())?;
        record.committed_object()
    }
}
