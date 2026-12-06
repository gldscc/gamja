//! Object protocol operations, bounded I/O, and persisted HTTP metadata.
pub(crate) mod condition;
pub(crate) mod copy;
pub(crate) mod encoding;
mod io;
mod metadata;
pub(crate) mod read;
mod validation;
pub(crate) mod write;
pub(crate) use condition::ObjectCondition;
pub(crate) use metadata::{encode_meta, now, publish_object, read_meta, storage_error, timestamp};
pub(crate) use validation::{
    ChecksumSelection, full_checksums_for, reject_unsupported_headers, validate_body,
    validate_copy_source, validate_metadata,
};

use contracts::object_meta::ObjectMeta;

/// Build persisted S3 attributes for a streamed console upload. The ETag is opaque, not an MD5.
pub fn console_upload_metadata(content_type: &str) -> model::Result<Vec<u8>> {
    if content_type.is_empty()
        || content_type.len() > 1024
        || !content_type.is_ascii()
        || !content_type.contains('/')
        || content_type.chars().any(char::is_control)
    {
        return Err(model::Error::InvalidArgument("invalid content type".into()));
    }
    let mut tag = [0; 16];
    getrandom::fill(&mut tag).map_err(model::Error::backend)?;
    let attributes = ObjectMeta {
        version: contracts::object_meta::S3_METADATA_VERSION,
        etag: format!("v1-web-{}", model::hex::encode(&tag)),
        content_type: content_type.into(),
        content_encoding: None,
        metadata: Default::default(),
        modified: now(),
        checksums: Default::default(),
    };
    encode_meta(&attributes).map_err(model::Error::backend)
}
/// Preserve source attributes while assigning the copy's modification time.
pub fn console_copy_metadata(source: &model::ObjectInfo) -> model::Result<Vec<u8>> {
    let mut attributes = read_meta(source).map_err(model::Error::backend)?;
    attributes.modified = now();
    encode_meta(&attributes).map_err(model::Error::backend)
}

pub(crate) fn put_trace() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| std::env::var_os("GAMJA_S3_PUT_TRACE").is_some())
}
