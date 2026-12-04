use super::{condition_matches, reject_unsupported_headers, timestamp};
use crate::{Gateway, authentication::authorize};
use s3s::{S3Request, S3Response, S3Result, dto::*};
pub(crate) async fn get(
    gateway: &Gateway,
    req: S3Request<GetObjectInput>,
) -> S3Result<S3Response<GetObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    reject_unsupported_headers(&req.headers)?;
    if req
        .input
        .version_id
        .as_deref()
        .is_some_and(|value| value != "null")
        || req.input.part_number.is_some()
        || req.input.if_modified_since.is_some()
        || req.input.if_unmodified_since.is_some()
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let had_range = req.input.range.is_some();
    let prepared = gateway
        .open_get(super::io::GetReadRequest {
            dataset,
            key: req.input.key,
            range: req.input.range,
            if_match: req.input.if_match,
            if_none_match: req.input.if_none_match,
        })
        .await?;
    let meta = prepared.meta;
    let etag = ETag::Strong(meta.etag);
    let full = prepared.full_size;
    let range = prepared.range;
    let length = range.end - range.start;
    let content_encoding =
        super::encoding::normalize(req.input.response_content_encoding.as_deref(), false)?
            .or(meta.content_encoding);
    let body = gateway.finish_get_body(prepared.body, range.start, length)?;
    let mut response = S3Response::new(GetObjectOutput {
        body: Some(body),
        content_length: Some(length as i64),
        content_type: Some(req.input.response_content_type.unwrap_or(meta.content_type)),
        content_encoding,
        metadata: Some(meta.metadata.into_iter().collect()),
        e_tag: Some(etag),
        last_modified: Some(timestamp(meta.modified)),
        accept_ranges: Some("bytes".to_owned()),
        checksum_crc32: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc32").cloned())
            .flatten(),
        checksum_crc32c: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc32c").cloned())
            .flatten(),
        checksum_crc64nvme: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc64nvme").cloned())
            .flatten(),
        checksum_md5: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("md5").cloned())
            .flatten(),
        checksum_sha256: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("sha256").cloned())
            .flatten(),
        ..Default::default()
    });
    if had_range {
        response.status = Some(http::StatusCode::PARTIAL_CONTENT);
        response.output.content_range =
            Some(format!("bytes {}-{}/{}", range.start, range.end - 1, full));
    }
    Ok(response)
}
pub(crate) async fn head(
    gateway: &Gateway,
    req: S3Request<HeadObjectInput>,
) -> S3Result<S3Response<HeadObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    if req
        .input
        .version_id
        .as_deref()
        .is_some_and(|value| value != "null")
        || req.input.part_number.is_some()
        || req.input.range.is_some()
        || req.input.if_modified_since.is_some()
        || req.input.if_unmodified_since.is_some()
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let (object, meta) = gateway.head_with_meta(dataset, req.input.key).await?;
    let etag = ETag::Strong(meta.etag);
    if req
        .input
        .if_match
        .as_ref()
        .is_some_and(|condition| !condition_matches(condition, &etag))
    {
        return Err(s3s::s3_error!(PreconditionFailed));
    }
    let response = S3Response::new(HeadObjectOutput {
        content_length: Some(object.size as i64),
        content_type: Some(meta.content_type),
        content_encoding: super::encoding::normalize(
            req.input.response_content_encoding.as_deref(),
            false,
        )?
        .or(meta.content_encoding),
        metadata: Some(meta.metadata.into_iter().collect()),
        e_tag: Some(etag.clone()),
        last_modified: Some(timestamp(meta.modified)),
        accept_ranges: Some("bytes".to_owned()),
        checksum_crc32: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc32").cloned())
            .flatten(),
        checksum_crc32c: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc32c").cloned())
            .flatten(),
        checksum_crc64nvme: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("crc64nvme").cloned())
            .flatten(),
        checksum_md5: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("md5").cloned())
            .flatten(),
        checksum_sha256: req
            .input
            .checksum_mode
            .is_some()
            .then(|| meta.checksums.get("sha256").cloned())
            .flatten(),
        ..Default::default()
    });
    if req
        .input
        .if_none_match
        .as_ref()
        .is_some_and(|condition| condition_matches(condition, &etag))
    {
        return Err(s3s::s3_error!(NotModified));
    }
    Ok(response)
}
