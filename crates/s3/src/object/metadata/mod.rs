use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{S3Result, dto::Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Read,
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ObjectMeta {
    pub version: u8,
    pub etag: String,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub metadata: HashMap<String, String>,
    pub modified: u64,
    #[serde(default)]
    pub checksums: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<CompletionMarker>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CompletionMarker {
    pub upload: String,
    pub signature: String,
}

pub(crate) fn storage_error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::NotFound => s3s::s3_error!(NoSuchKey),
        model::Error::InvalidArgument(_) => s3s::s3_error!(InvalidArgument),
        model::Error::Conflict(_) => s3s::s3_error!(PreconditionFailed),
        model::Error::ResourceExhausted(_) => s3s::s3_error!(SlowDown),
        model::Error::OutcomeUnknown(_) => s3s::s3_error!(ServiceUnavailable),
        _ => s3s::s3_error!(InternalError),
    }
}

const METADATA_MAGIC: &[u8] = b"GAMJA_S3_META_V2\0";

pub(crate) fn encode_meta(metadata: &ObjectMeta) -> S3Result<Vec<u8>> {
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
    let mut bytes = METADATA_MAGIC.to_vec();
    // Sorted JSON object keys keep the receiver fingerprint stable across process restarts.
    let value = serde_json::to_value(metadata).map_err(|_| s3s::s3_error!(InternalError))?;
    serde_json::to_writer(&mut bytes, &value).map_err(|_| s3s::s3_error!(InternalError))?;
    model::validate_application_metadata(&bytes).map_err(|_| s3s::s3_error!(MetadataTooLarge))?;
    Ok(bytes)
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
    if object.application_metadata.len() > model::MAX_APPLICATION_METADATA_BYTES {
        return Err(s3s::s3_error!(InternalError));
    }
    if let Some(bytes) = object.application_metadata.strip_prefix(METADATA_MAGIC) {
        let mut meta: ObjectMeta =
            serde_json::from_slice(bytes).map_err(|_| s3s::s3_error!(InternalError))?;
        if meta.version != 2
            || super::encoding::normalize(meta.content_encoding.as_deref(), false)
                .ok()
                .as_ref()
                != Some(&meta.content_encoding)
        {
            return Err(s3s::s3_error!(InternalError));
        }
        if let Some(modified) = object.modified_unix_seconds {
            meta.modified = modified;
        }
        return Ok(meta);
    }
    Ok(ObjectMeta {
        version: 2,
        etag: format!("v1-{}", object.version),
        content_type: "application/octet-stream".to_owned(),
        content_encoding: None,
        metadata: HashMap::new(),
        modified: object.modified_unix_seconds.unwrap_or(0),
        checksums: HashMap::new(),
        completion: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn older_v2_metadata_has_no_encoding_and_omits_new_field() {
        let value = serde_json::json!({"version":2,"etag":"old","content_type":"application/octet-stream","metadata":{},"modified":0});
        let meta: ObjectMeta = serde_json::from_value(value).unwrap();
        assert!(meta.content_encoding.is_none());
        assert!(
            serde_json::to_value(&meta)
                .unwrap()
                .get("content_encoding")
                .is_none()
        );
        assert!(encode_meta(&meta).is_ok());
    }
}
