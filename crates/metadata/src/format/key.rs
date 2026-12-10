use super::*;
pub(crate) fn operation_key(dataset: DatasetId, operation: OperationId) -> [u8; 24] {
    let mut key = [0u8; 24];
    key[..8].copy_from_slice(&dataset.0.to_be_bytes());
    key[8..].copy_from_slice(&operation.0.to_be_bytes());
    key
}

pub(crate) fn decode_operation_key(key: &[u8]) -> Result<OperationCursor> {
    let mut decoder = Decoder(key);
    let dataset = DatasetId(u64::from_be_bytes(decoder.take()?));
    let operation = OperationId(u128::from_be_bytes(decoder.take()?));
    if !decoder.0.is_empty() {
        return Err(Error::corruption("invalid operation key length"));
    }
    Ok((dataset, operation))
}

pub(crate) fn object_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    validate_object_key_len(key)?;
    let mut bytes = Vec::with_capacity(8 + key.len());
    bytes.extend_from_slice(&dataset.0.to_be_bytes());
    bytes.extend_from_slice(key.as_bytes());
    Ok(bytes)
}

pub(crate) fn decode_operation(
    bytes: &[u8],
    dataset: DatasetId,
    operation: OperationId,
) -> Result<OperationRecord> {
    let record = OperationRecord::decode(bytes)?;
    if record.request.dataset_id != dataset || record.request.operation_id != operation {
        return Err(Error::corruption(
            "operation key and record identity differ",
        ));
    }
    Ok(record)
}

pub(crate) fn decode_object(
    bytes: &[u8],
    dataset: DatasetId,
    key: &str,
) -> Result<CommittedObject> {
    let record = OperationRecord::decode(bytes)?;
    if record.request.dataset_id != dataset || record.request.key != key {
        return Err(Error::corruption(
            "namespace key and record identity differ",
        ));
    }
    record.committed_object()
}

pub(crate) fn decode_description(
    bytes: &[u8],
    dataset: DatasetId,
    key: &str,
) -> Result<(CommittedObject, Vec<u8>)> {
    let record = OperationRecord::decode(bytes)?;
    if record.request.dataset_id != dataset || record.request.key != key {
        return Err(Error::corruption(
            "namespace key and record identity differ",
        ));
    }
    let Outcome::Committed {
        generation,
        receipt,
    } = record.outcome
    else {
        return Err(Error::corruption(
            "namespace refers to an uncommitted operation",
        ));
    };
    Ok((
        CommittedObject {
            dataset_id: dataset,
            key: record.request.key,
            generation,
            receipt,
        },
        record.application_metadata,
    ))
}
