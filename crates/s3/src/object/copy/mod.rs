use super::{
    ObjectCondition as S3Condition, encode_meta, now, publish_object, reject_unsupported_headers,
    storage_error, timestamp, validate_copy_source, validate_metadata,
};
use crate::{Gateway, authentication::authorize};
use contracts::object_meta::ObjectMeta;
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectReference};
use s3s::{S3Request, S3Response, S3Result, dto::*};

struct CloneCandidate {
    source_object: ObjectInfo,
    target_key: String,
    expected: ObjectCondition,
    meta: ObjectMeta,
}

enum CloneOutcome {
    Cloned { modified: u64 },
    Fallback(Box<CloneCandidate>),
}

async fn try_clone_object(
    gateway: &Gateway,
    mut candidate: CloneCandidate,
) -> S3Result<CloneOutcome> {
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let Some(cloner) = state.storage.cloning() else {
                return Ok(CloneOutcome::Fallback(Box::new(candidate)));
            };
            if candidate.source_object.size > cloner.max_bytes() {
                return Ok(CloneOutcome::Fallback(Box::new(candidate)));
            }
            let domain = cloner.domain_id();
            candidate.meta.modified = now();
            let modified = candidate.meta.modified;
            let encoded = encode_meta(&candidate.meta)?;
            cloner
                .clone_object(
                    domain,
                    &candidate.source_object,
                    &candidate.target_key,
                    candidate.expected,
                    &encoded,
                )
                .map_err(storage_error)?;
            Ok(CloneOutcome::Cloned { modified })
        })
        .await
}

async fn copy_via_staging(
    gateway: &Gateway,
    destination: DatasetId,
    candidate: CloneCandidate,
) -> S3Result<u64> {
    gateway
        .copy_object_streaming(
            candidate.source_object,
            destination,
            candidate.target_key,
            candidate.meta,
            candidate.expected,
        )
        .await
}

struct SseCopyRequest<'a> {
    source_dataset: DatasetId,
    source_bucket: &'a str,
    source_key: &'a str,
    destination: DatasetId,
    dest_bucket: &'a str,
    target_key: String,
    expected: ObjectCondition,
    meta: ObjectMeta,
    dest_spec: Option<crate::kms::SseKmsRequestSpec>,
}

async fn copy_with_sse_kms(
    gateway: &Gateway,
    req: SseCopyRequest<'_>,
) -> S3Result<(u64, Option<ServerSideEncryption>, Option<String>)> {
    let SseCopyRequest {
        source_dataset,
        source_bucket,
        source_key,
        destination,
        dest_bucket,
        target_key,
        expected,
        mut meta,
        dest_spec,
    } = req;
    let kms = gateway
        .state
        .config
        .security
        .sse_kms
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"))?;
    let state = gateway.state.clone();
    let max_bytes = gateway.state.config.limits.max_object_bytes;
    let src_key_owned = source_key.to_owned();
    let raw_bytes = gateway
        .blocking(move || {
            let read = contracts::shard::read(
                &state.storage,
                contracts::shard::ReadRequest {
                    dataset: source_dataset,
                    key: &src_key_owned,
                    expected_version: None,
                },
            )
            .map_err(storage_error)?;
            if read.object.size > max_bytes {
                return Err(s3s::s3_error!(EntityTooLarge));
            }
            let mut buf = Vec::with_capacity(read.object.size as usize);
            read.body
                .copy(0, read.object.size, &mut buf)
                .map_err(storage_error)?;
            Ok(buf)
        })
        .await?;
    let source_sse = meta.sse_kms.take();
    let plaintext = match &source_sse {
        Some(sse) => {
            let plain = crate::kms::decrypt_sse_kms_payload(
                kms.as_ref(),
                source_bucket,
                source_key,
                sse,
                &raw_bytes,
            )
            .await?;
            plain.to_vec()
        }
        None => raw_bytes,
    };
    let target_spec = match dest_spec {
        Some(spec) => spec,
        None => {
            let prev = source_sse
                .ok_or_else(|| s3s::s3_error!(InternalError, "missing SSE-KMS copy spec"))?;
            crate::kms::SseKmsRequestSpec {
                key_id: Some(prev.key_id),
                context: prev.encryption_context,
            }
        }
    };
    let (ciphertext, new_sse) = crate::kms::encrypt_sse_kms_payload(
        kms.as_ref(),
        dest_bucket,
        &target_key,
        &target_spec,
        plaintext,
    )
    .await?;
    let kid = new_sse.key_id.clone();
    meta.sse_kms = Some(new_sse);
    let state = gateway.state.clone();
    let modified = gateway
        .blocking(move || {
            let mut cursor = std::io::Cursor::new(ciphertext);
            publish_object(
                &state,
                destination,
                &target_key,
                &mut cursor,
                &mut meta,
                expected,
            )?;
            Ok(meta.modified)
        })
        .await?;
    Ok((
        modified,
        Some(ServerSideEncryption::from_static(
            crate::kms::SSE_ALGORITHM_KMS,
        )),
        Some(kid),
    ))
}

pub(crate) async fn copy(
    gateway: &Gateway,
    req: S3Request<CopyObjectInput>,
) -> S3Result<S3Response<CopyObjectOutput>> {
    let destination = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let dest_sse_spec = crate::kms::parse_sse_kms_headers(&req.headers)?;
    if dest_sse_spec.is_some() && gateway.state.config.security.sse_kms.is_none() {
        return Err(s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"));
    }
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
    if version_id.as_deref().is_some_and(|value| value != "null") {
        return Err(s3s::s3_error!(NotImplemented));
    }
    validate_copy_source(&bucket, &key)?;
    let source_condition = S3Condition::parse(
        req.input.copy_source_if_match.clone(),
        req.input.copy_source_if_none_match.clone(),
        req.input.copy_source_if_modified_since.clone(),
        req.input.copy_source_if_unmodified_since.clone(),
    )?;
    let dest_condition =
        S3Condition::from_etags(req.input.if_match.clone(), req.input.if_none_match.clone());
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
    source_condition.evaluate_source(&meta.etag)?;
    let expected = gateway
        .check_write_condition(destination, &req.input.key, &dest_condition)
        .await?;
    if req
        .input
        .metadata_directive
        .as_ref()
        .is_some_and(|directive| directive.as_str() == "REPLACE")
    {
        meta.metadata = req.input.metadata.unwrap_or_default().into_iter().collect();
        validate_metadata(&meta.metadata)?;
        meta.content_encoding = content_encoding;
        meta.content_type = req
            .input
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned());
    }
    let etag = meta.etag.clone();
    let target_key = req.input.key;
    let same_location =
        source == destination && bucket.as_ref() == req.input.bucket && key.as_ref() == target_key;
    let (modified, sse_alg_out, sse_kid_out) =
        if dest_sse_spec.is_some() || (meta.sse_kms.is_some() && !same_location) {
            copy_with_sse_kms(
                gateway,
                SseCopyRequest {
                    source_dataset: source,
                    source_bucket: &bucket,
                    source_key: &key,
                    destination,
                    dest_bucket: &req.input.bucket,
                    target_key,
                    expected,
                    meta,
                    dest_spec: dest_sse_spec,
                },
            )
            .await?
        } else {
            let sse_alg = meta
                .sse_kms
                .as_ref()
                .map(|_| ServerSideEncryption::from_static(crate::kms::SSE_ALGORITHM_KMS));
            let sse_kid = meta.sse_kms.as_ref().map(|s| s.key_id.clone());
            let clone_eligible = source == destination
                && object.dataset_id == destination
                && object.key != target_key
                && matches!(object.reference, ObjectReference::Blob(_));
            let candidate = CloneCandidate {
                source_object: object,
                target_key,
                expected,
                meta,
            };
            let modified = if clone_eligible {
                match try_clone_object(gateway, candidate).await? {
                    CloneOutcome::Cloned { modified } => modified,
                    CloneOutcome::Fallback(candidate) => {
                        copy_via_staging(gateway, destination, *candidate).await?
                    }
                }
            } else {
                copy_via_staging(gateway, destination, candidate).await?
            };
            (modified, sse_alg, sse_kid)
        };
    Ok(S3Response::new(CopyObjectOutput {
        copy_object_result: Some(CopyObjectResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            ..Default::default()
        }),
        server_side_encryption: sse_alg_out,
        ssekms_key_id: sse_kid_out,
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests;
