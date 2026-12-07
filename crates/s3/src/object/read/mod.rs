use super::{ObjectCondition, reject_unsupported_headers, timestamp};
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
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let condition = ObjectCondition::parse(
        req.input.if_match,
        req.input.if_none_match,
        req.input.if_modified_since,
        req.input.if_unmodified_since,
    )?;
    let had_range = req.input.range.is_some();
    let mut prepared = gateway
        .open_get(super::io::GetReadRequest {
            dataset,
            key: req.input.key.clone(),
            range: req.input.range,
            condition,
        })
        .await?;
    let sse = prepared.meta.sse_kms.take();
    if let Some(ref s) = sse {
        crate::kms::validate_stored_sse_kms(s)?;
    }
    let meta = prepared.meta;
    let etag = ETag::Strong(meta.etag);
    let (full, range, body, sse_alg_out, sse_kid_out) = if let Some(sse) = sse {
        let kms = gateway
            .state
            .config
            .security
            .sse_kms
            .as_ref()
            .ok_or_else(|| s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"))?;
        let cipher_bytes = match prepared.body {
            super::io::GetReadBody::Inline { bytes, .. } => bytes,
            super::io::GetReadBody::Stream(_) => {
                return Err(s3s::s3_error!(
                    InternalError,
                    "unexpected streamed SSE-KMS body"
                ));
            }
        };
        let plain = crate::kms::decrypt_sse_kms_payload(
            kms.as_ref(),
            &req.input.bucket,
            &req.input.key,
            &sse,
            &cipher_bytes,
        )
        .await?;
        let full = plain.len() as u64;
        let range = match req.input.range {
            Some(r) => r.check(full).map_err(|_| s3s::s3_error!(InvalidRange))?,
            None => 0..full,
        };
        let slice = bytes::Bytes::copy_from_slice(&plain[range.start as usize..range.end as usize]);
        (
            full,
            range,
            StreamingBlob::from(slice),
            Some(ServerSideEncryption::from_static(
                crate::kms::SSE_ALGORITHM_KMS,
            )),
            Some(sse.key_id),
        )
    } else {
        let full = prepared.full_size;
        let range = prepared.range;
        let length = range.end - range.start;
        let body = gateway.finish_get_body(prepared.body, range.start, length)?;
        (full, range, body, None, None)
    };
    let length = range.end - range.start;
    let content_encoding =
        super::encoding::normalize(req.input.response_content_encoding.as_deref(), false)?
            .or(meta.content_encoding);
    let mut response = S3Response::new(GetObjectOutput {
        body: Some(body),
        content_length: Some(length as i64),
        content_type: Some(req.input.response_content_type.unwrap_or(meta.content_type)),
        content_encoding,
        metadata: Some(meta.metadata.into_iter().collect()),
        e_tag: Some(etag),
        last_modified: Some(timestamp(meta.modified)),
        accept_ranges: Some("bytes".to_owned()),
        server_side_encryption: sse_alg_out,
        ssekms_key_id: sse_kid_out,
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
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let condition = ObjectCondition::parse(
        req.input.if_match,
        req.input.if_none_match,
        req.input.if_modified_since,
        req.input.if_unmodified_since,
    )?;
    let (object, mut meta) = gateway.head_with_meta(dataset, req.input.key).await?;
    condition.evaluate_read(&meta.etag)?;
    let sse = meta.sse_kms.take();
    if let Some(ref s) = sse {
        crate::kms::validate_stored_sse_kms(s)?;
    }
    let content_length = sse
        .as_ref()
        .map_or(object.size as i64, |s| s.plaintext_len as i64);
    let sse_alg_out = sse
        .as_ref()
        .map(|_| ServerSideEncryption::from_static(crate::kms::SSE_ALGORITHM_KMS));
    let sse_kid_out = sse.map(|s| s.key_id);
    let etag = ETag::Strong(meta.etag);
    let response = S3Response::new(HeadObjectOutput {
        content_length: Some(content_length),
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
        server_side_encryption: sse_alg_out,
        ssekms_key_id: sse_kid_out,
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
    Ok(response)
}
