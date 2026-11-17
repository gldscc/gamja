use super::{condition_matches, now, reject_unsupported_headers, timestamp, validate_metadata};
use crate::{Gateway, authentication::authorize};
use s3s::{S3Request, S3Response, S3Result, dto::*};
pub(crate) async fn copy(
    gateway: &Gateway,
    req: S3Request<CopyObjectInput>,
) -> S3Result<S3Response<CopyObjectOutput>> {
    let destination = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let content_encoding =
        super::encoding::request(req.input.content_encoding.as_deref(), &req.headers, false)?;
    let CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = req.input.copy_source.clone()
    else {
        return Err(s3s::s3_error!(NotImplemented));
    };
    if version_id.as_deref().is_some_and(|value| value != "null")
        || req.input.copy_source_if_modified_since.is_some()
        || req.input.copy_source_if_unmodified_since.is_some()
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let source = authorize(&gateway.state, &req, &bucket, false)?;
    if !crate::authentication::allowed(
        &gateway.state,
        &req,
        "s3:GetObject",
        Some(&bucket),
        Some(&key),
    )
    .await?
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let (object, mut meta) = gateway.head_with_meta(source, key.to_string()).await?;
    let etag = ETag::Strong(meta.etag.clone());
    if req
        .input
        .copy_source_if_match
        .as_ref()
        .is_some_and(|condition| !condition_matches(condition, &etag))
        || req
            .input
            .copy_source_if_none_match
            .as_ref()
            .is_some_and(|condition| condition_matches(condition, &etag))
    {
        return Err(s3s::s3_error!(PreconditionFailed));
    }
    let expected = gateway
        .check_write_condition(
            destination,
            &req.input.key,
            req.input.if_match.as_ref(),
            req.input.if_none_match.as_ref(),
        )
        .await?;
    if req
        .input
        .metadata_directive
        .as_ref()
        .is_some_and(|directive| directive.as_str() == "REPLACE")
    {
        meta.metadata = req.input.metadata.unwrap_or_default();
        validate_metadata(&meta.metadata)?;
        meta.content_encoding = content_encoding;
        meta.content_type = req
            .input
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned());
    }
    let size = object.size;
    let spool = gateway.download_spool(object, 0, size).await?;
    meta.modified = now();
    meta.completion = None;
    let modified = meta.modified;
    let etag = meta.etag.clone();
    gateway
        .put_spool(destination, req.input.key, spool, meta, expected)
        .await?;
    Ok(S3Response::new(CopyObjectOutput {
        copy_object_result: Some(CopyObjectResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            ..Default::default()
        }),
        ..Default::default()
    }))
}
