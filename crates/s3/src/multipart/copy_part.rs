//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber=N&uploadId=ID` + `x-amz-copy-source`).

use std::{collections::BTreeMap, io::Read};

use md5::{Digest as _, Md5};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use sha2::Sha256;

use super::common::{MAX_PART_NUMBER, staged_checksums};
use super::part::{PartCommit, commit_part_blocking, recover_before_stage};
use crate::{
    Gateway,
    authentication::authorize,
    object::{ObjectCondition, now, reject_unsupported_headers, timestamp, validate_copy_source},
    server::{StagedBody, internal, safe_id},
};

struct ValidatedCopyRequest {
    principal: String,
    source_bucket: String,
    source_key: String,
    source_condition: ObjectCondition,
    byte_range: Option<(u64, u64)>,
}

pub(crate) async fn copy_part(
    gateway: &Gateway,
    req: S3Request<UploadPartCopyInput>,
) -> S3Result<S3Response<UploadPartCopyOutput>> {
    let validated = validate_copy_request(gateway, &req)?;
    let source = authorize(&gateway.state, &req, &validated.source_bucket, false)?;
    if !crate::authentication::allowed(
        &gateway.state,
        &req,
        "s3:GetObject",
        Some(&validated.source_bucket),
        Some(&validated.source_key),
    )
    .await?
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let (object, meta) = gateway.head_with_meta(source, validated.source_key).await?;
    validated.source_condition.evaluate_source(&meta.etag)?;
    let (start, length) = resolve_copy_range(
        validated.byte_range,
        object.size,
        gateway.state.config.limits.max_object_bytes,
    )?;
    recover_before_stage(
        gateway,
        &req.input.upload_id,
        &req.input.bucket,
        &req.input.key,
        &validated.principal,
    )
    .await?;
    let staged = gateway.download_staged(object, start, length).await?;
    let (staged, etag, checksums) = gateway
        .blocking(move || {
            let mut staged = staged;
            let (etag, checksums) = hash_staged_body(&mut staged)?;
            Ok((staged, etag, checksums))
        })
        .await?;
    let response_etag = etag.clone();
    let response_checksums = checksums.clone();
    let id = req.input.upload_id;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let commit = PartCommit {
        id,
        bucket: req.input.bucket,
        key: req.input.key,
        principal: validated.principal,
        part_number: req.input.part_number,
        bytes: staged.bytes,
        etag,
        checksums,
        staged,
    };
    gateway
        .blocking(move || {
            let _lock = lock;
            commit_part_blocking(&state, commit)
        })
        .await?;
    Ok(copy_part_output(response_etag, now(), &response_checksums))
}

fn validate_copy_request(
    gateway: &Gateway,
    req: &S3Request<UploadPartCopyInput>,
) -> S3Result<ValidatedCopyRequest> {
    let principal = crate::authentication::owner(&gateway.state, req)?;
    authorize(&gateway.state, req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    if !(1..=MAX_PART_NUMBER).contains(&req.input.part_number) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    safe_id(&req.input.upload_id)?;
    let CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = req.input.copy_source.clone()
    else {
        return Err(s3s::s3_error!(NotImplemented));
    };
    validate_copy_source(&bucket, &key)?;
    if version_id.as_deref().is_some_and(|value| value != "null")
        || req.input.copy_source_sse_customer_algorithm.is_some()
        || req.input.copy_source_sse_customer_key.is_some()
        || req.input.copy_source_sse_customer_key_md5.is_some()
        || req.input.sse_customer_algorithm.is_some()
        || req.input.sse_customer_key.is_some()
        || req.input.sse_customer_key_md5.is_some()
        || req.input.expected_bucket_owner.is_some()
        || req.input.expected_source_bucket_owner.is_some()
        || req.input.request_payer.is_some()
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let source_condition = ObjectCondition::parse(
        req.input.copy_source_if_match.clone(),
        req.input.copy_source_if_none_match.clone(),
        req.input.copy_source_if_modified_since.clone(),
        req.input.copy_source_if_unmodified_since.clone(),
    )?;
    let byte_range = req
        .input
        .copy_source_range
        .as_deref()
        .map(parse_copy_source_range)
        .transpose()?;
    Ok(ValidatedCopyRequest {
        principal,
        source_bucket: bucket.into(),
        source_key: key.into(),
        source_condition,
        byte_range,
    })
}

/// Parses an S3 `x-amz-copy-source-range` header of the exact form `bytes=first-last`.
fn parse_copy_source_range(raw: &str) -> S3Result<(u64, u64)> {
    let spec = raw
        .strip_prefix("bytes=")
        .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
    let (first_str, last_str) = spec
        .split_once('-')
        .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
    if first_str.is_empty()
        || last_str.is_empty()
        || !first_str.bytes().all(|b| b.is_ascii_digit())
        || !last_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let first = first_str
        .parse::<u64>()
        .map_err(|_| s3s::s3_error!(InvalidArgument))?;
    let last = last_str
        .parse::<u64>()
        .map_err(|_| s3s::s3_error!(InvalidArgument))?;
    if first > last {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok((first, last))
}

fn resolve_copy_range(
    requested: Option<(u64, u64)>,
    object_size: u64,
    max_object_bytes: u64,
) -> S3Result<(u64, u64)> {
    let (start, length) = match requested {
        None => (0, object_size),
        Some((first, last)) => {
            if last >= object_size {
                return Err(s3s::s3_error!(InvalidArgument));
            }
            let length = last
                .checked_sub(first)
                .and_then(|diff| diff.checked_add(1))
                .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
            (first, length)
        }
    };
    if length > max_object_bytes {
        return Err(s3s::s3_error!(EntityTooLarge));
    }
    Ok((start, length))
}

fn hash_staged_body(staged: &mut StagedBody) -> S3Result<(String, BTreeMap<String, String>)> {
    let mut md5 = Md5::new();
    let mut sha256 = Sha256::new();
    let mut crc32 = crc32fast::Hasher::new();
    let mut total = 0u64;
    if let Some(buffer) = staged.take_buffered() {
        let slice = buffer.as_slice();
        md5.update(slice);
        sha256.update(slice);
        crc32.update(slice);
        total = slice.len() as u64;
        staged.set_buffered(buffer);
    } else {
        let mut reader = staged.reader()?;
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut chunk).map_err(internal)?;
            if read == 0 {
                break;
            }
            let slice = &chunk[..read];
            md5.update(slice);
            sha256.update(slice);
            crc32.update(slice);
            total = total
                .checked_add(read as u64)
                .ok_or_else(|| s3s::s3_error!(InternalError))?;
        }
    }
    if total != staged.bytes {
        return Err(s3s::s3_error!(
            InternalError,
            "Staged copy part length mismatch"
        ));
    }
    staged.md5 = md5.finalize().into();
    staged.sha256 = sha256.finalize().into();
    staged.crc32 = crc32.finalize();
    Ok((model::hex::encode(&staged.md5), staged_checksums(staged)))
}

fn copy_part_output(
    etag: String,
    modified: u64,
    checksums: &BTreeMap<String, String>,
) -> S3Response<UploadPartCopyOutput> {
    S3Response::new(UploadPartCopyOutput {
        copy_part_result: Some(CopyPartResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            checksum_crc32: checksums.get("crc32").cloned(),
            checksum_crc32c: checksums.get("crc32c").cloned(),
            checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
            checksum_md5: checksums.get("md5").cloned(),
            checksum_sha256: checksums.get("sha256").cloned(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;

    use base64::Engine;

    use super::*;
    use crate::server::{Config, staging};

    #[test]
    fn parse_and_resolve_copy_source_range_edge_cases() {
        assert_eq!(parse_copy_source_range("bytes=0-0").unwrap(), (0, 0));
        assert_eq!(
            parse_copy_source_range("bytes=10-5242879").unwrap(),
            (10, 5_242_879)
        );
        for malformed in [
            "",
            "0-10",
            "BYTES=0-10",
            "bytes=",
            "bytes=-10",
            "bytes=10-",
            "bytes=10-9",
            "bytes=+0-10",
            "bytes=0-+10",
            "bytes=0-1,2-3",
            "bytes= 0-1",
            "bytes=0-1 ",
            "bytes=abc-10",
            "bytes=0-999999999999999999999999999999",
        ] {
            let err = parse_copy_source_range(malformed).unwrap_err();
            assert_eq!(
                err.code(),
                &s3s::S3ErrorCode::InvalidArgument,
                "expected InvalidArgument for {malformed:?}"
            );
        }

        // Full object when no range is specified (including empty object).
        assert_eq!(resolve_copy_range(None, 0, 1024).unwrap(), (0, 0));
        assert_eq!(resolve_copy_range(None, 100, 1024).unwrap(), (0, 100));
        assert_eq!(
            resolve_copy_range(None, 2048, 1024).unwrap_err().code(),
            &s3s::S3ErrorCode::EntityTooLarge
        );

        // Bounded slices and out-of-bounds rejections.
        assert_eq!(resolve_copy_range(Some((0, 9)), 10, 1024).unwrap(), (0, 10));
        assert_eq!(resolve_copy_range(Some((5, 5)), 10, 1024).unwrap(), (5, 1));
        assert_eq!(
            resolve_copy_range(Some((0, 0)), 0, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::InvalidArgument
        );
        assert_eq!(
            resolve_copy_range(Some((0, 10)), 10, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::InvalidArgument
        );
        assert_eq!(
            resolve_copy_range(Some((0, 1024)), 2048, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::EntityTooLarge
        );
    }

    #[test]
    fn hash_staged_body_matches_across_empty_buffered_and_spill_backings() {
        let quota = Arc::new(staging::Quota::with_used(0, 1024 * 1024).unwrap());

        // 1. Empty backing
        let mut empty = StagedBody::empty(quota.clone());
        let (etag, checksums) = hash_staged_body(&mut empty).unwrap();
        assert_eq!(etag, model::hex::encode(&Md5::digest(b"")));
        assert_eq!(
            checksums.get("sha256").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(Sha256::digest(b""))
                    .as_str()
            )
        );
        assert_eq!(
            checksums.get("crc32").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(0u32.to_be_bytes())
                    .as_str()
            )
        );

        // 2. Buffered backing (PutBuffer)
        let payload = b"gamja-upload-part-copy-buffered-and-spill-check";
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::new(
            dir.path().to_owned(),
            crate::test_support::in_memory_persistent_state(),
        );
        cfg.admission.memory_reserve = Some(Arc::new(|_| Ok(Box::new(()))));
        let mut buf = staging::reserve_buffered(&cfg, payload.len(), false).unwrap();
        buf.data.extend_from_slice(payload);
        let mut buffered = StagedBody::empty(quota.clone());
        buffered.reserve_output(payload.len() as u64).unwrap();
        buffered.set_buffered(buf);

        let (buf_etag, buf_checksums) = hash_staged_body(&mut buffered).unwrap();
        let expected_etag = model::hex::encode(&Md5::digest(payload));
        assert_eq!(buf_etag, expected_etag);
        assert_eq!(
            buf_checksums.get("sha256").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(Sha256::digest(payload))
                    .as_str()
            )
        );
        // Ensure buffer was restored into StagedBody for subsequent persistence.
        let restored = buffered.take_buffered().expect("buffer restored");
        assert_eq!(restored.as_slice(), payload);

        // 3. Spill-file backing
        let mut spill = StagedBody::new_spill(dir.path(), quota).unwrap();
        spill.reserve_output(payload.len() as u64).unwrap();
        spill.spill_file_mut().unwrap().write_all(payload).unwrap();
        spill.spill_file_mut().unwrap().flush().unwrap();
        let (spill_etag, spill_checksums) = hash_staged_body(&mut spill).unwrap();
        assert_eq!(spill_etag, buf_etag);
        assert_eq!(spill_checksums, buf_checksums);
    }

    #[tokio::test]
    async fn upload_part_copy_rejects_control_separator_in_copy_source() {
        let dir = tempfile::tempdir().unwrap();
        let persistent = crate::test_support::in_memory_persistent_state();
        let storage = persistent.parts.clone();
        let mut cfg = Config::new(dir.path().to_owned(), persistent);
        cfg.security
            .buckets
            .insert("bucket".into(), model::DatasetId(1));
        cfg.security.credentials.push(crate::Credential {
            access_key: "key".into(),
            secret_key: "secret".into(),
            buckets: vec!["bucket".into()],
            read: true,
            write: true,
        });
        let gw = Gateway::build(storage, cfg, false).unwrap();

        for (src_bucket, src_key) in [("bucket", "evil\x1ekey"), ("bad\x1ebucket", "ok")] {
            let input = UploadPartCopyInput::builder()
                .bucket("bucket".into())
                .key("dst".into())
                .part_number(1)
                .upload_id("0123456789abcdef0123456789abcdef".into())
                .copy_source(CopySource::Bucket {
                    bucket: src_bucket.into(),
                    key: src_key.into(),
                    version_id: None,
                })
                .build()
                .unwrap();
            let req = S3Request {
                input,
                method: http::Method::PUT,
                uri: http::Uri::from_static(
                    "/bucket/dst?partNumber=1&uploadId=0123456789abcdef0123456789abcdef",
                ),
                headers: http::HeaderMap::new(),
                extensions: http::Extensions::new(),
                credentials: Some(s3s::auth::Credentials {
                    access_key: "key".into(),
                    secret_key: "secret".into(),
                }),
                region: None,
                service: None,
                trailing_headers: None,
            };
            let err = copy_part(&gw, req).await.unwrap_err();
            assert_eq!(err.code(), &s3s::S3ErrorCode::InvalidArgument);
        }
    }
}
