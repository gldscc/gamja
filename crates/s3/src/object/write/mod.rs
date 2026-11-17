use super::{
    ObjectMeta, now, reject_unsupported_headers, storage_error, validate_body, validate_metadata,
};
use crate::{Gateway, authentication::authorize};
use base64::Engine;
use s3s::{S3Request, S3Response, S3Result, dto::*};
use std::collections::HashMap;
pub(crate) async fn put(
    gateway: &Gateway,
    req: S3Request<PutObjectInput>,
) -> S3Result<S3Response<PutObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let content_encoding = super::encoding::request(
        req.input.content_encoding.as_deref(),
        &req.headers,
        req.trailing_headers.is_some(),
    )?;
    if req.input.write_offset_bytes.is_some() {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let metadata = req.input.metadata.unwrap_or_default();
    validate_metadata(&metadata)?;
    let expected = gateway
        .check_write_condition(
            dataset,
            &req.input.key,
            req.input.if_match.as_ref(),
            req.input.if_none_match.as_ref(),
        )
        .await?;
    let spool = gateway.spool_body(req.input.body, &req.headers).await?;
    if req
        .input
        .content_length
        .is_some_and(|length| length < 0 || length as u64 != spool.bytes)
    {
        return Err(s3s::s3_error!(IncompleteBody));
    }
    validate_body(&spool, &req.headers, req.trailing_headers)?;
    let etag = hex::encode(spool.md5);
    let mut checksums = HashMap::from([
        (
            "crc32".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(spool.crc32.to_be_bytes()),
        ),
        (
            "md5".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(spool.md5),
        ),
        (
            "sha256".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(spool.sha256),
        ),
    ]);
    if let Some(value) = &spool.crc32c {
        checksums.insert("crc32c".to_owned(), value.clone());
    }
    if let Some(value) = &spool.crc64nvme {
        checksums.insert("crc64nvme".to_owned(), value.clone());
    }
    let output_checksums = checksums.clone();
    gateway
        .put_spool(
            dataset,
            req.input.key,
            spool,
            ObjectMeta {
                version: 2,
                etag: etag.clone(),
                content_type: req
                    .input
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                content_encoding,
                metadata,
                modified: now(),
                checksums,
                completion: None,
            },
            expected,
        )
        .await?;
    Ok(S3Response::new(PutObjectOutput {
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: output_checksums.get("crc32").cloned(),
        checksum_crc32c: output_checksums.get("crc32c").cloned(),
        checksum_crc64nvme: output_checksums.get("crc64nvme").cloned(),
        checksum_md5: output_checksums.get("md5").cloned(),
        checksum_sha256: output_checksums.get("sha256").cloned(),
        ..Default::default()
    }))
}
pub(crate) async fn delete(
    gateway: &Gateway,
    req: S3Request<DeleteObjectInput>,
) -> S3Result<S3Response<DeleteObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    if req
        .input
        .version_id
        .as_deref()
        .is_some_and(|value| value != "null")
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let state = gateway.state.clone();
    let key = req.input.key;
    gateway
        .blocking(move || {
            match state
                .storage
                .delete_object(dataset, &key, model::ObjectCondition::Any)
            {
                Ok(()) | Err(model::Error::NotFound) => {}
                Err(error) => return Err(storage_error(error)),
            }
            Ok(())
        })
        .await?;
    Ok(S3Response::new(DeleteObjectOutput::default()))
}
