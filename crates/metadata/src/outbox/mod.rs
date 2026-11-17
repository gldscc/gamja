//! A bounded durable delivery queue. Operation history is not a startup recovery work list.
use crate::{MetadataStore, error::*, format::*};
use contracts::{DecisionOutbox, MAX_DECISION_BATCH, MAX_DECISION_OUTBOX};
use kv::{Database, TableDefinition, WriteTransaction};
use model::*;
use std::ops::Bound;
pub(crate) const OUTBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("decision_outbox");

pub(crate) fn feature_enabled(database: &Database) -> Result<bool> {
    let tx = database.begin_read().map_err(backend)?;
    let system = tx.open_table(SYSTEM).map_err(backend)?;
    match system
        .get("decision_outbox_version")
        .map_err(backend)?
        .map(|v| v.value())
    {
        None => Err(corrupt(
            "metadata decision outbox feature missing; offline migration required",
        )),
        Some(1) => {
            let table = tx.open_table(OUTBOX).map_err(backend)?;
            if table.len().map_err(backend)? > MAX_DECISION_OUTBOX as u64 {
                return Err(corrupt("decision outbox exceeds capacity"));
            }
            Ok(true)
        }
        Some(_) => Err(corrupt("unsupported decision outbox feature")),
    }
}
/// Stop new preparations before consuming a client stream while notification capacity is exhausted.
pub(crate) fn admit_upload(
    tx: &WriteTransaction<'_>,
    request: &UploadRequest,
    enabled: bool,
) -> Result<()> {
    if !enabled {
        return Ok(());
    }
    let table = tx.open_table(OUTBOX).map_err(backend)?;
    let key = operation_key(request.dataset_id, request.operation_id);
    if let Some(value) = table.get(key.as_slice()).map_err(backend)? {
        if value.value() != [1] {
            return Err(corrupt("invalid decision outbox marker"));
        }
        return Ok(());
    }
    if table.len().map_err(backend)? >= MAX_DECISION_OUTBOX as u64 {
        return Err(Error::ResourceExhausted(
            "terminal decision outbox is full".into(),
        ));
    }
    Ok(())
}
pub(crate) fn enqueue(
    tx: &WriteTransaction<'_>,
    record: &OperationRecord,
    enabled: bool,
) -> Result<()> {
    if !enabled {
        return Ok(());
    }
    if matches!(record.outcome, Outcome::Pending) {
        return Err(corrupt("cannot enqueue pending decision"));
    }
    let mut table = tx.open_table(OUTBOX).map_err(backend)?;
    let key = operation_key(record.request.dataset_id, record.request.operation_id);
    if let Some(value) = table.get(key.as_slice()).map_err(backend)? {
        if value.value() != [1] {
            return Err(corrupt("invalid decision outbox marker"));
        }
        return Ok(());
    }
    if table.len().map_err(backend)? >= MAX_DECISION_OUTBOX as u64 {
        return Err(Error::ResourceExhausted(
            "terminal decision outbox is full".into(),
        ));
    }
    table.insert(key.as_slice(), &[1][..]).map_err(backend)?;
    Ok(())
}
impl DecisionOutbox for MetadataStore {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        if !self.outbox_enabled {
            return Err(Error::InvalidArgument(
                "legacy metadata requires explicit history reconciliation",
            ));
        }
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "outbox batch must contain 1..=128 entries",
            ));
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let queue = tx.open_table(OUTBOX).map_err(backend)?;
        if queue.len().map_err(backend)? > MAX_DECISION_OUTBOX as u64 {
            return Err(corrupt("decision outbox exceeds capacity"));
        }
        let operations = tx.open_table(OPERATIONS).map_err(backend)?;
        let after = after.map(|(d, o)| operation_key(d, o));
        let lower = after
            .as_ref()
            .map_or(Bound::Unbounded, |key| Bound::Excluded(key.as_slice()));
        let mut result = Vec::with_capacity(limit);
        for row in queue
            .range::<&[u8]>((lower, Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (key, value) = row.map_err(backend)?;
            if value.value() != [1] {
                return Err(corrupt("invalid decision outbox marker"));
            }
            let (dataset, operation) = decode_operation_key(key.value())?;
            let value = operations
                .get(key.value())
                .map_err(backend)?
                .ok_or_else(|| corrupt("outbox decision missing operation"))?;
            let record = decode_operation(value.value(), dataset, operation)?;
            if matches!(record.outcome, Outcome::Pending) {
                return Err(corrupt("outbox points to pending operation"));
            }
            result.push(record.decision()?);
        }
        Ok(result)
    }
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()> {
        if !self.outbox_enabled {
            return Err(Error::InvalidArgument(
                "legacy metadata has no decision outbox",
            ));
        }
        let (dataset, operation) = match decision {
            OperationDecision::Pending(_) => {
                return Err(Error::InvalidArgument(
                    "pending decision cannot be acknowledged",
                ));
            }
            OperationDecision::Aborted(request) => (request.dataset_id, request.operation_id),
            OperationDecision::Committed(object) => {
                (object.dataset_id, object.receipt.operation_id)
            }
        };
        let key = operation_key(dataset, operation);
        let tx = self.database.begin_write().map_err(backend)?;
        {
            let operations = tx.open_table(OPERATIONS).map_err(backend)?;
            let value = operations
                .get(key.as_slice())
                .map_err(backend)?
                .ok_or(Error::NotFound)?;
            let record = decode_operation(value.value(), dataset, operation)?;
            if record.decision()? != *decision {
                return Err(conflict("outbox acknowledgement decision mismatch"));
            }
        }
        {
            let mut queue = tx.open_table(OUTBOX).map_err(backend)?;
            let Some(value) = queue.get(key.as_slice()).map_err(backend)? else {
                return Ok(());
            };
            if value.value() != [1] {
                return Err(corrupt("invalid decision outbox marker"));
            }
            drop(value);
            queue.remove(key.as_slice()).map_err(backend)?;
        }
        tx.commit().map_err(unknown_commit)
    }
}

/// Receipt pointers in queued committed notifications are replay-only roots. Aborted requests
/// contain no receipt; their not-yet-finalized native manifests are handled by the Blob collector.
pub fn visit_snapshot_outbox_receipts(
    tx: &kv::ReadTransaction,
    emit: &mut dyn FnMut(PreparedReceipt) -> Result<()>,
) -> Result<()> {
    let version = tx
        .open_table(SYSTEM)
        .map_err(backend)?
        .get("decision_outbox_version")
        .map_err(backend)?
        .map(|v| v.value());
    if version != Some(1) {
        return Err(corrupt("unsupported or missing decision outbox feature"));
    }
    let queue = tx.open_table(OUTBOX).map_err(backend)?;
    if queue.len().map_err(backend)? > MAX_DECISION_OUTBOX as u64 {
        return Err(corrupt("decision outbox exceeds capacity"));
    }
    let operations = tx.open_table(OPERATIONS).map_err(backend)?;
    let mut count = 0u64;
    for row in queue.iter().map_err(backend)? {
        let (key, value) = row.map_err(backend)?;
        if value.value() != [1] {
            return Err(corrupt("invalid decision outbox marker"));
        }
        let (dataset, operation) = decode_operation_key(key.value())?;
        let value = operations
            .get(key.value())
            .map_err(backend)?
            .ok_or_else(|| corrupt("outbox points to missing operation"))?;
        let record = decode_operation(value.value(), dataset, operation)?;
        match record.outcome {
            Outcome::Pending => return Err(corrupt("outbox points to pending operation")),
            Outcome::Aborted => {}
            Outcome::Committed { receipt, .. } => emit(receipt)?,
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| corrupt("outbox count overflow"))?;
    }
    if count != queue.len().map_err(backend)? {
        return Err(corrupt("decision outbox count mismatch"));
    }
    Ok(())
}
