use contracts::object_meta::{self, ObjectMeta, S3_METADATA_VERSION};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{S3Result, dto::Timestamp};
use std::{
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn storage_error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::NotFound => s3s::s3_error!(NoSuchKey),
        model::Error::InvalidArgument(_) | model::Error::InvalidInput(_) => {
            s3s::s3_error!(InvalidArgument)
        }
        model::Error::Conflict(_) => s3s::s3_error!(PreconditionFailed),
        model::Error::ResourceExhausted(_) => s3s::s3_error!(SlowDown),
        model::Error::OutcomeUnknown(_) => s3s::s3_error!(ServiceUnavailable),
        _ => s3s::s3_error!(InternalError),
    }
}

pub(crate) fn encode_meta(metadata: &ObjectMeta) -> S3Result<Vec<u8>> {
    if metadata.version != S3_METADATA_VERSION {
        return Err(s3s::s3_error!(InternalError));
    }
    if super::encoding::normalize(metadata.content_encoding.as_deref(), false)
        .ok()
        .as_ref()
        != Some(&metadata.content_encoding)
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid persisted Content-Encoding"
        ));
    }
    object_meta::encode(metadata).map_err(|error| match error {
        model::Error::InvalidArgument(_) | model::Error::InvalidInput(_) => {
            s3s::s3_error!(MetadataTooLarge)
        }
        _ => s3s::s3_error!(InternalError),
    })
}

pub(crate) fn publish_object(
    state: &crate::server::State,
    dataset: DatasetId,
    key: &str,
    input: &mut dyn Read,
    metadata: &mut ObjectMeta,
    condition: ObjectCondition,
) -> S3Result<ObjectInfo> {
    metadata.modified = now();
    let bytes = encode_meta(metadata)?;
    state
        .storage
        .put_object(dataset, key, input, condition, &bytes)
        .map_err(storage_error)
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(crate) fn timestamp(seconds: u64) -> Timestamp {
    (UNIX_EPOCH + std::time::Duration::from_secs(seconds)).into()
}

pub(crate) fn read_meta(object: &ObjectInfo) -> S3Result<ObjectMeta> {
    let meta = object_meta::decode_object(object).map_err(|_| s3s::s3_error!(InternalError))?;
    if super::encoding::normalize(meta.content_encoding.as_deref(), false)
        .ok()
        .as_ref()
        != Some(&meta.content_encoding)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok(meta)
}
