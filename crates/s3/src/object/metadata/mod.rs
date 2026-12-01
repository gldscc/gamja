use contracts::object_meta::{self, ObjectMeta as WireObjectMeta, S3_METADATA_VERSION};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{S3Result, dto::Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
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
}

impl From<&ObjectMeta> for WireObjectMeta {
    fn from(meta: &ObjectMeta) -> Self {
        Self {
            checksums: meta
                .checksums
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
            content_encoding: meta.content_encoding.clone(),
            content_type: meta.content_type.clone(),
            etag: meta.etag.clone(),
            metadata: meta
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
            modified: meta.modified,
            version: meta.version,
        }
    }
}

impl From<WireObjectMeta> for ObjectMeta {
    fn from(meta: WireObjectMeta) -> Self {
        Self {
            version: meta.version,
            etag: meta.etag,
            content_type: meta.content_type,
            content_encoding: meta.content_encoding,
            metadata: meta.metadata.into_iter().collect(),
            modified: meta.modified,
            checksums: meta.checksums.into_iter().collect(),
        }
    }
}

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
    let wire = WireObjectMeta::from(metadata);
    object_meta::encode(&wire).map_err(|error| match error {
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
    Ok(ObjectMeta::from(meta))
}
