use std::ops::Bound;
pub(crate) mod publication;
mod roots;
pub use roots::{visit_snapshot_datasets, visit_snapshot_receipts};

use contracts::{MAX_OBJECT_BATCH, NamespacePort};
use model::*;

use crate::{MetadataStore, format::*};

fn validate_list_bounds(
    dataset: DatasetId,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    if prefix.len() > MAX_OBJECT_KEY_BYTES
        || after.is_some_and(|v| v.len() > MAX_OBJECT_KEY_BYTES)
        || limit == 0
        || limit > MAX_OBJECT_BATCH
    {
        return Err(Error::InvalidArgument(
            "invalid listing prefix, cursor, or batch size".into(),
        ));
    }
    let mut beginning = dataset.0.to_be_bytes().to_vec();
    beginning.extend_from_slice(prefix.as_bytes());
    let after_key = after.map(|key| object_key(dataset, key)).transpose()?;
    Ok((beginning, after_key))
}

impl MetadataStore {
    /// Return the same single admitted owner view after decoding the current namespace row.
    pub fn describe_at(
        &self,
        snapshot: kv::Snapshot,
        dataset: DatasetId,
        key: &str,
    ) -> Result<(CommittedObject, Vec<u8>, kv::Snapshot)> {
        let encoded = object_key(dataset, key)?;
        let tx = self.database.begin_read_at(snapshot)?;
        let (object, metadata) = {
            let table = tx.open_table(OBJECTS)?;
            table
                .get_with(encoded.as_slice(), |raw| {
                    decode_description(raw, dataset, key)
                })?
                .ok_or(Error::NotFound)?
        };
        Ok((object, metadata, tx.into_snapshot()?))
    }

    /// List namespace objects with their current attributes at the caller's exact snapshot.
    pub fn list_objects_at(
        &self,
        snapshot: &kv::Snapshot,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let (beginning, after_key) = validate_list_bounds(dataset, prefix, after, limit)?;
        let lower = match &after_key {
            Some(after) if after.as_slice() >= beginning.as_slice() => {
                Bound::Excluded(after.as_slice())
            }
            _ => Bound::Included(beginning.as_slice()),
        };
        let tx = self.database.begin_read_at(snapshot.try_clone()?)?;
        let table = tx.open_table(OBJECTS)?;
        let mut objects = Vec::with_capacity(limit + 1);
        for row in table.range::<&[u8]>((lower, Bound::Unbounded))? {
            let (key, value) = row?;
            if !key.value().starts_with(&beginning) {
                break;
            }
            let key = std::str::from_utf8(&key.value()[8..])
                .map_err(|_| Error::corruption("invalid namespace key"))?;
            let (object, metadata) = decode_description(value.value(), dataset, key)?;
            objects.push(ObjectInfo::from_blob(object, metadata)?);
            if objects.len() > limit {
                break;
            }
        }
        let next_cursor = if objects.len() > limit {
            objects.pop();
            objects.last().map(|v| v.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}
impl NamespacePort for MetadataStore {
    fn describe_object(&self, dataset: DatasetId, key: &str) -> Result<(CommittedObject, Vec<u8>)> {
        let encoded = object_key(dataset, key)?;
        let tx = self.database.begin_read()?;
        let table = tx.open_table(OBJECTS)?;
        table
            .get_with(encoded.as_slice(), |raw| {
                decode_description(raw, dataset, key)
            })?
            .ok_or(Error::NotFound)
    }
    fn publication_metadata(&self) -> &dyn contracts::NamespacePublication {
        self
    }
    fn commit_object(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<CommittedObject> {
        self.commit_object_record(request, receipt, condition, metadata)
    }
    fn object_metadata(&self, dataset: DatasetId, operation: OperationId) -> Result<Vec<u8>> {
        let tx = self.database.begin_read()?;
        let table = tx.open_table(OPERATIONS)?;
        let key = operation_key(dataset, operation);
        let record = table
            .get_with(key.as_slice(), |raw| {
                decode_operation(raw, dataset, operation)
            })?
            .ok_or(Error::NotFound)?;
        record.committed_object()?;
        Ok(record.application_metadata)
    }

    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        const OP_BATCH_SIZE: u128 = 64;
        if let Some(allocator) = &self.allocator {
            return allocator.allocate_operation(dataset);
        }
        self.op_batches.try_update_entry(dataset.0, |slot| {
            if let Some(batch) = slot
                && batch.next <= batch.end
            {
                let allocated = batch.next;
                batch.next += 1;
                return Ok(OperationId(allocated));
            }
            let tx = self.database.begin_write_for(dataset.0)?;
            let batch_start;
            let batch_end;
            {
                let mut counters = tx.open_table(OP_COUNTERS)?;
                let current = match counters.get(dataset.0)? {
                    Some(bytes) => {
                        let raw = bytes.value();
                        if raw.len() != 16 {
                            return Err(Error::corruption("invalid binary operation counter"));
                        }
                        binary::read_u128_be(raw)?
                    }
                    None => {
                        let operations = tx.open_table(OPERATIONS)?;
                        let first = operation_key(dataset, OperationId(0));
                        let last = operation_key(dataset, OperationId(u128::MAX));
                        if operations
                            .range(first.as_slice()..=last.as_slice())?
                            .next()
                            .transpose()?
                            .is_some()
                        {
                            return Err(Error::corruption(
                                "missing OP_COUNTERS entry for dataset with existing operations",
                            ));
                        }
                        0
                    }
                };
                batch_start = current.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("operation ID space exhausted".into())
                })?;
                batch_end = batch_start.saturating_add(OP_BATCH_SIZE - 1);
                counters.insert(dataset.0, batch_end.to_be_bytes().as_slice())?;
            }
            tx.commit()?;
            *slot = Some(crate::database::OpBatch {
                next: batch_start + 1,
                end: batch_end,
            });
            Ok(OperationId(batch_start))
        })
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let encoded = object_key(dataset, key)?;
        let tx = self.database.begin_write_for(dataset.0)?;
        {
            let mut objects = tx.open_table(OBJECTS)?;
            let current = objects
                .get(encoded.as_slice())?
                .map(|v| decode_object(v.value(), dataset, key))
                .transpose()?;
            match condition {
                ObjectCondition::Any => {}
                ObjectCondition::Missing => {
                    if current.is_some() {
                        return Err(Error::conflict("object exists"));
                    }
                }
                ObjectCondition::Version(expected) => {
                    let object =
                        current.ok_or_else(|| Error::conflict("object no longer exists"))?;
                    if ObjectInfo::from_blob(object, Vec::new())?.version != expected {
                        return Err(Error::conflict("object version changed"));
                    }
                }
            }
            objects.remove(encoded.as_slice())?;
        }
        tx.commit()
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<NamespacePage> {
        let (beginning, after_key) = validate_list_bounds(dataset, prefix, after, limit)?;
        let lower = match &after_key {
            Some(after) if after.as_slice() >= beginning.as_slice() => {
                Bound::Excluded(after.as_slice())
            }
            _ => Bound::Included(beginning.as_slice()),
        };
        let tx = self.database.begin_read()?;
        let table = tx.open_table(OBJECTS)?;
        let mut objects = Vec::with_capacity(limit + 1);
        for row in table.range::<&[u8]>((lower, Bound::Unbounded))? {
            let (key, value) = row?;
            if !key.value().starts_with(&beginning) {
                break;
            }
            let key = std::str::from_utf8(&key.value()[8..])
                .map_err(|_| Error::corruption("invalid namespace key"))?;
            objects.push(decode_object(value.value(), dataset, key)?);
            if objects.len() > limit {
                break;
            }
        }
        let next_cursor = if objects.len() > limit {
            objects.pop();
            objects.last().map(|v| v.key.clone())
        } else {
            None
        };
        Ok(NamespacePage {
            objects,
            next_cursor,
        })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let source_key = object_key(dataset, source)?;
        let destination_key = object_key(dataset, destination)?;
        let tx = self.database.begin_write_for(dataset.0)?;
        {
            let mut table = tx.open_table(OBJECTS)?;
            let mut record = {
                let value = table.get(source_key.as_slice())?.ok_or(Error::NotFound)?;
                let record = OperationRecord::decode(value.value())?;
                decode_object(value.value(), dataset, source)?;
                record
            };
            if source == destination {
                return Ok(());
            }
            let generation = table
                .get(destination_key.as_slice())?
                .map(|v| decode_object(v.value(), dataset, destination))
                .transpose()?
                .map_or(0, |v| v.generation)
                .checked_add(1)
                .ok_or_else(|| Error::conflict("namespace generation exhausted"))?;
            record.request.key = destination.to_owned();
            record.request.expected_generation = generation - 1;
            if let Outcome::Committed {
                generation: old, ..
            } = &mut record.outcome
            {
                *old = generation;
            }
            let bytes = record.encode()?;
            table.insert(destination_key.as_slice(), bytes.as_slice())?;
            table.remove(source_key.as_slice())?;
        }
        tx.commit()
    }
}
