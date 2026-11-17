use model::{
    CommittedObject, DatasetId, Error, OperationCursor, OperationDecision, OperationId,
    PreparedReceipt, Result, UploadRequest,
};

pub(crate) fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 4096 {
        return Err(Error::InvalidArgument(
            "key must contain 1..=4096 UTF-8 bytes",
        ));
    }
    Ok(())
}

pub(crate) fn validate_receipt(
    dataset: DatasetId,
    operation: OperationId,
    receipt: &PreparedReceipt,
) -> Result<()> {
    if receipt.dataset_id != dataset || receipt.operation_id != operation {
        return Err(Error::Corruption(
            "receipt identifies another operation".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_object(object: &CommittedObject) -> Result<()> {
    if object.generation == 0
        || object.key.is_empty()
        || object.key.len() > 4096
        || object.dataset_id != object.receipt.dataset_id
    {
        return Err(Error::Corruption("invalid committed object".into()));
    }
    Ok(())
}

pub(crate) fn validate_committed(
    request: &UploadRequest,
    receipt: &PreparedReceipt,
    object: &CommittedObject,
) -> Result<()> {
    validate_object(object)?;
    if object.dataset_id != request.dataset_id
        || object.key != request.key
        || &object.receipt != receipt
        || request.expected_generation.checked_add(1) != Some(object.generation)
    {
        return Err(Error::Corruption(
            "commit result does not match upload".into(),
        ));
    }
    Ok(())
}

pub(crate) fn decision_cursor(decision: &OperationDecision) -> Result<OperationCursor> {
    match decision {
        OperationDecision::Pending(request) | OperationDecision::Aborted(request) => {
            if request.validate().is_err() {
                return Err(Error::Corruption(
                    "invalid request in operation decision".into(),
                ));
            }
            Ok((request.dataset_id, request.operation_id))
        }
        OperationDecision::Committed(object) => {
            validate_object(object)?;
            Ok((object.dataset_id, object.receipt.operation_id))
        }
    }
}
