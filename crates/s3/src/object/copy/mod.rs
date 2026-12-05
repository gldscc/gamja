use super::{
    condition_matches, encode_meta, now, reject_unsupported_headers, storage_error, timestamp,
    validate_metadata,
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
    mut candidate: CloneCandidate,
) -> S3Result<u64> {
    let size = candidate.source_object.size;
    let staged = gateway
        .download_staged(candidate.source_object, 0, size)
        .await?;
    candidate.meta.modified = now();
    let modified = candidate.meta.modified;
    gateway
        .put_staged(
            destination,
            candidate.target_key,
            staged,
            candidate.meta,
            candidate.expected,
        )
        .await?;
    Ok(modified)
}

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
    Ok(S3Response::new(CopyObjectOutput {
        copy_object_result: Some(CopyObjectResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            ..Default::default()
        }),
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests;
