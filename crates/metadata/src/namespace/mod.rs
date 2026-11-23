use std::ops::Bound;
pub(crate) mod publication;
mod roots;
pub use roots::visit_snapshot_receipts;

use contracts::{MAX_OBJECT_BATCH, NamespacePort};
use kv::Durability;
use model::*;

use crate::{MetadataStore, error::*, format::*};

fn validate_list_bounds(
    dataset: DatasetId,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    if prefix.len() > MAX_KEY_BYTES
        || after.is_some_and(|v| v.len() > MAX_KEY_BYTES)
        || limit == 0
        || limit > MAX_OBJECT_BATCH
    {
        return Err(Error::InvalidArgument(
            "invalid listing prefix, cursor, or batch size",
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
            let value = table.get(encoded.as_slice())?.ok_or(Error::NotFound)?;
            decode_description(value.value(), dataset, key)?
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
                .map_err(|_| corrupt("invalid namespace key"))?;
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
        let value = table.get(encoded.as_slice())?.ok_or(Error::NotFound)?;
        decode_description(value.value(), dataset, key)
    }
    fn publication_metadata(&self) -> Option<&dyn contracts::NamespacePublication> {
        Some(self)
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
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(OPERATIONS).map_err(backend)?;
        let key = operation_key(dataset, operation);
        let value = table
            .get(key.as_slice())
            .map_err(backend)?
            .ok_or(Error::NotFound)?;
        let record = decode_operation(value.value(), dataset, operation)?;
        record.committed_object()?;
        Ok(record.application_metadata)
    }

    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        if let Some(allocator) = &self.allocator {
            return allocator.allocate_operation(dataset);
        }
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        let next;
        {
            let mut system = tx.open_table(SYSTEM).map_err(backend)?;
            let high_key = format!("operation/{}/high", dataset.0);
            let low_key = format!("operation/{}/low", dataset.0);
            let high = system
                .get(high_key.as_str())
                .map_err(backend)?
                .map_or(0, |v| v.value());
            let low = system
                .get(low_key.as_str())
                .map_err(backend)?
                .map_or(0, |v| v.value());
            let reserved = ((high as u128) << 64) | low as u128;
            let operations = tx.open_table(OPERATIONS).map_err(backend)?;
            let first = operation_key(dataset, OperationId(0));
            let last = operation_key(dataset, OperationId(u128::MAX));
            let existing = operations
                .range(first.as_slice()..=last.as_slice())
                .map_err(backend)?
                .next_back()
                .transpose()
                .map_err(backend)?
                .map(|(key, _)| decode_operation_key(key.value()).map(|(_, op)| op.0))
                .transpose()?
                .unwrap_or(0);
            next = reserved
                .max(existing)
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("operation ID space exhausted".into()))?;
            system
                .insert(high_key.as_str(), (next >> 64) as u64)
                .map_err(backend)?;
            system
                .insert(low_key.as_str(), next as u64)
                .map_err(backend)?;
        }
        tx.commit().map_err(unknown_commit)?;
        Ok(OperationId(next))
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let encoded = object_key(dataset, key)?;
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        {
            let mut objects = tx.open_table(OBJECTS).map_err(backend)?;
            let current = objects
                .get(encoded.as_slice())
                .map_err(backend)?
                .map(|v| decode_object(v.value(), dataset, key))
                .transpose()?;
            match condition {
                ObjectCondition::Any => {}
                ObjectCondition::Missing => {
                    if current.is_some() {
                        return Err(conflict("object exists"));
                    }
                }
                ObjectCondition::Version(expected) => {
                    let object = current.ok_or_else(|| conflict("object no longer exists"))?;
                    if ObjectInfo::from_blob(object, Vec::new())?.version != expected {
                        return Err(conflict("object version changed"));
                    }
                }
            }
            objects.remove(encoded.as_slice()).map_err(backend)?;
        }
        tx.commit().map_err(unknown_commit)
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
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(OBJECTS).map_err(backend)?;
        let mut objects = Vec::with_capacity(limit + 1);
        for row in table
            .range::<&[u8]>((lower, Bound::Unbounded))
            .map_err(backend)?
        {
            let (key, value) = row.map_err(backend)?;
            if !key.value().starts_with(&beginning) {
                break;
            }
            let key = std::str::from_utf8(&key.value()[8..])
                .map_err(|_| corrupt("invalid namespace key"))?;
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
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        {
            let mut table = tx.open_table(OBJECTS).map_err(backend)?;
            let mut record = {
                let value = table
                    .get(source_key.as_slice())
                    .map_err(backend)?
                    .ok_or(Error::NotFound)?;
                let record = OperationRecord::decode(value.value())?;
                decode_object(value.value(), dataset, source)?;
                record
            };
            if source == destination {
                return Ok(());
            }
            let generation = table
                .get(destination_key.as_slice())
                .map_err(backend)?
                .map(|v| decode_object(v.value(), dataset, destination))
                .transpose()?
                .map_or(0, |v| v.generation)
                .checked_add(1)
                .ok_or_else(|| conflict("namespace generation exhausted"))?;
            record.request.key = destination.to_owned();
            record.request.expected_generation = generation - 1;
            if let Outcome::Committed {
                generation: old, ..
            } = &mut record.outcome
            {
                *old = generation;
            }
            let bytes = record.encode();
            table
                .insert(destination_key.as_slice(), bytes.as_slice())
                .map_err(backend)?;
            table.remove(source_key.as_slice()).map_err(backend)?;
        }
        tx.commit().map_err(unknown_commit)
    }
}
