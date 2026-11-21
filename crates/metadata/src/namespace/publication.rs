//! Immutable request-ID mapping points to the existing authoritative operation decision.
use crate::{MetadataStore, error::*, format::*};
use contracts::{NamespacePort, NamespacePublication};
use kv::{Durability, WriteTransaction};
use model::*;

pub(crate) const PUBLICATIONS: kv::TableDefinition<&[u8], &[u8]> =
    kv::TableDefinition::new("object_publications");
fn key(request: &PublicationRequest) -> [u8; 40] {
    let mut key = [0; 40];
    key[..8].copy_from_slice(&request.dataset_id.0.to_be_bytes());
    key[8..].copy_from_slice(&request.request_id.0);
    key
}
fn decode(bytes: &[u8], fingerprint: ChunkId) -> Result<OperationId> {
    if bytes.len() != 49 || bytes[0] != 1 {
        return Err(corrupt("invalid publication mapping"));
    }
    if bytes[1..33] != fingerprint.0 {
        return Err(conflict(
            "publication request ID reused with a different request",
        ));
    }
    Ok(OperationId(u128::from_be_bytes(
        bytes[33..].try_into().unwrap(),
    )))
}
fn pending_in(
    tx: &WriteTransaction<'_>,
    request: &PublicationRequest,
    fingerprint: ChunkId,
) -> Result<Option<OperationRecord>> {
    let table = tx.open_table(PUBLICATIONS).map_err(backend)?;
    let Some(value) = table.get(key(request).as_slice()).map_err(backend)? else {
        return Ok(None);
    };
    let operation = decode(value.value(), fingerprint)?;
    let operations = tx.open_table(OPERATIONS).map_err(backend)?;
    let value = operations
        .get(operation_key(request.dataset_id, operation).as_slice())
        .map_err(backend)?
        .ok_or_else(|| corrupt("publication points to missing operation"))?;
    Ok(Some(decode_operation(
        value.value(),
        request.dataset_id,
        operation,
    )?))
}
impl MetadataStore {
    pub(crate) fn ensure_publication_schema(&self, repair: bool) -> Result<()> {
        let version = {
            let tx = self.database.begin_read().map_err(backend)?;
            tx.open_table(SYSTEM)
                .map_err(backend)?
                .get("object_publication_version")
                .map_err(backend)?
                .map(|v| v.value())
        };
        if version == Some(1) {
            let tx = self.database.begin_read().map_err(backend)?;
            tx.open_table(PUBLICATIONS).map_err(backend)?;
            return Ok(());
        }
        if version.is_some() {
            return Err(corrupt("unknown publication schema feature"));
        }
        if !repair {
            return Err(Error::Conflict(
                "publication schema requires initialization".into(),
            ));
        }
        // Additive feature initialization preserves all schema-2 namespace and operation rows.
        let tx = self.database.begin_write().map_err(backend)?;
        tx.open_table(PUBLICATIONS).map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("object_publication_version", 1)
            .map_err(backend)?;
        tx.commit().map_err(unknown_commit)
    }
}
impl NamespacePublication for MetadataStore {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let fingerprint = request.fingerprint()?;
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(PUBLICATIONS).map_err(backend)?;
        let Some(value) = table.get(key(request).as_slice()).map_err(backend)? else {
            return Ok(None);
        };
        let operation = decode(value.value(), fingerprint)?;
        let operations = tx.open_table(OPERATIONS).map_err(backend)?;
        let value = operations
            .get(operation_key(request.dataset_id, operation).as_slice())
            .map_err(backend)?
            .ok_or_else(|| corrupt("publication points to missing operation"))?;
        let record = decode_operation(value.value(), request.dataset_id, operation)?;
        if record.request.key != request.key
            || matches!(record.outcome, Outcome::Committed { .. })
                && record.application_metadata != request.application_metadata
        {
            return Err(corrupt("publication key mismatch"));
        }
        match record.outcome {
            Outcome::Pending => Ok(None),
            Outcome::Aborted => Err(conflict("publication operation was aborted")),
            Outcome::Committed { .. } => Ok(Some(ObjectInfo::from_blob(
                record.committed_object()?,
                record.application_metadata,
            )?)),
        }
    }
    fn reserve_publication(&self, request: &PublicationRequest) -> Result<UploadRequest> {
        let fingerprint = request.fingerprint()?;
        let operation = self.allocate_operation(request.dataset_id)?;
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        if let Some(existing) = pending_in(&tx, request, fingerprint)? {
            if matches!(existing.outcome, Outcome::Aborted) {
                return Err(conflict("publication operation was aborted"));
            }
            crate::outbox::admit_upload(&tx, &existing.request, self.outbox_enabled)?;
            return Ok(existing.request);
        }
        let objects = tx.open_table(OBJECTS).map_err(backend)?;
        let current = objects
            .get(object_key(request.dataset_id, &request.key)?.as_slice())
            .map_err(backend)?
            .map(|v| decode_object(v.value(), request.dataset_id, &request.key))
            .transpose()?;
        match request.condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing => {
                if current.is_some() {
                    return Err(conflict("object exists"));
                }
            }
            ObjectCondition::Version(version) => {
                if current
                    .as_ref()
                    .map(|object| ObjectInfo::from_blob(object.clone(), vec![]))
                    .transpose()?
                    .is_none_or(|object| object.version != version)
                {
                    return Err(conflict("object version changed"));
                }
            }
        }
        let upload = UploadRequest {
            dataset_id: request.dataset_id,
            key: request.key.clone(),
            operation_id: operation,
            expected_generation: current.map_or(0, |object| object.generation),
        };
        crate::outbox::admit_upload(&tx, &upload, self.outbox_enabled)?;
        upload
            .expected_generation
            .checked_add(1)
            .ok_or_else(|| conflict("namespace generation exhausted"))?;
        let mut mapping = vec![1];
        mapping.extend(fingerprint.0);
        mapping.extend(operation.0.to_be_bytes());
        tx.open_table(PUBLICATIONS)
            .map_err(backend)?
            .insert(key(request).as_slice(), mapping.as_slice())
            .map_err(backend)?;
        tx.open_table(OPERATIONS)
            .map_err(backend)?
            .insert(
                operation_key(request.dataset_id, operation).as_slice(),
                OperationRecord::pending(upload.clone()).encode().as_slice(),
            )
            .map_err(backend)?;
        drop(objects);
        tx.commit().map_err(unknown_commit)?;
        Ok(upload)
    }
    fn commit_publication(
        &self,
        request: &PublicationRequest,
        upload: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        let fingerprint = request.fingerprint()?;
        let tx = self.database.begin_write().map_err(backend)?;
        let record = pending_in(&tx, request, fingerprint)?.ok_or(Error::NotFound)?;
        record.check_request(upload)?;
        drop(tx);
        self.commit_object_record(
            upload,
            receipt,
            request.condition,
            &request.application_metadata,
        )
    }
}
