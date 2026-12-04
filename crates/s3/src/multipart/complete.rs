use std::{collections::BTreeMap, sync::Arc};

use s3s::{S3Request, S3Response, S3Result, dto::*};
use sha2::Digest;

use super::common::{
    CompositeEtag, RequestChecksums, complete_output, completion_signature,
    extract_completed_parts, needs_full_checksums,
};
use super::{reader::PartsReader, records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{
        condition_matches, encode_meta, full_checksums, now, read_meta, reject_unsupported_headers,
    },
};

struct NativeCompleteContext {
    dataset: model::DatasetId,
    id: String,
    bucket: String,
    key: String,
    principal: String,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    request_checksums: RequestChecksums,
    mpu_object_size: Option<i64>,
    if_match: Option<ETagCondition>,
    if_none_match: Option<ETagCondition>,
}

pub(crate) async fn complete(
    gateway: &Gateway,
    mut req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let web_memory = req.extensions.get::<super::web::Memory>().cloned();
    let request_lease = crate::authentication::lease(&req);
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = Arc::new(extract_completed_parts(req.input.multipart_upload.take())?);
    let request_checksums = RequestChecksums::take_from_complete(&mut req.input);
    let signature = completion_signature(&parts, &request_checksums)?;
    let id = req.input.upload_id;
    crate::server::safe_id(&id)?;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone());
    let ctx = NativeCompleteContext {
        dataset,
        id,
        bucket,
        key,
        principal,
        parts,
        signature,
        request_checksums,
        mpu_object_size: req.input.mpu_object_size,
        if_match: req.input.if_match,
        if_none_match: req.input.if_none_match,
    };
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            let _web_memory = web_memory;
            let _request_lease = request_lease;
            complete_blocking(&state, ctx)
        })
        .await?;
    Ok(complete_output(response.0, response.1, etag, &checksums))
}

fn complete_blocking(
    state: &Arc<crate::server::State>,
    ctx: NativeCompleteContext,
) -> S3Result<(String, BTreeMap<String, String>)> {
    let mut upload = load_upload(state, &ctx.id, &ctx.bucket, &ctx.key, &ctx.principal)?;
    if matches!(upload.value.phase, Phase::Aborting) {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    if let Some(completed) = &upload.value.session.completed {
        if completed.signature != ctx.signature {
            return Err(s3s::s3_error!(InvalidPart));
        }
        return Ok((
            completed.etag.clone(),
            upload.value.session.metadata.checksums,
        ));
    }
    if let Phase::Completing {
        signature: previous,
        condition,
        publication_signature,
    } = &upload.value.phase
    {
        if previous != &ctx.signature {
            return Err(s3s::s3_error!(InvalidPart));
        }
        let condition = condition.clone();
        let publication_signature = *publication_signature;
        return resume_completing(
            state,
            &mut upload,
            &ctx.id,
            ctx.parts,
            ctx.signature,
            &condition,
            publication_signature,
        );
    }
    if upload.value.inflight.is_some() {
        quota::recover_inflight(state, &upload)?;
        upload = load_upload(
            state,
            &ctx.id,
            &ctx.bucket,
            &ctx.key,
            &upload.value.session.owner,
        )?;
    }
    let (etag, publication_signature) = validate_parts_and_hash(
        state,
        &upload.value,
        &ctx.parts,
        &ctx.signature,
        ctx.mpu_object_size,
    )?;
    verify_full_checksums(
        state,
        &mut upload.value,
        &ctx.id,
        &ctx.parts,
        &ctx.request_checksums,
    )?;
    let condition = resolve_condition(
        state,
        &upload.value,
        ctx.dataset,
        &ctx.key,
        ctx.if_match.as_ref(),
        ctx.if_none_match.as_ref(),
    )?;
    commit_and_publish(
        state,
        &mut upload,
        ctx,
        etag,
        publication_signature,
        condition,
    )
}

fn resume_completing(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    id: &str,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    condition: &Frozen,
    publication_signature: [u8; 32],
) -> S3Result<(String, BTreeMap<String, String>)> {
    let request = publication_request(&upload.value, publication_signature, condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "Durable publication receiver required"))?;
    // Query before constructing/reading parts: acknowledged results outlive part cleanup and current namespace contents.
    let object = match receiver.lookup_publication(&request).map_err(error)? {
        Some(object) => object,
        None => receiver
            .put_object_once(
                &request,
                &mut PartsReader::new(state.clone(), id.to_owned(), upload.value.dataset, parts),
            )
            .map_err(error)?,
    };
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn validate_parts_and_hash(
    state: &crate::server::State,
    upload: &Upload,
    parts: &[CompletedPart],
    signature: &str,
    mpu_object_size: Option<i64>,
) -> S3Result<(String, [u8; 32])> {
    let mut composite = CompositeEtag::new(state.config.limits.max_object_bytes);
    let mut publication_hash = sha2::Sha256::new();
    publication_hash.update(b"gamja/s3/multipart/immutable-input/v1\0");
    publication_hash.update(signature.as_bytes());
    for (index, selected) in parts.iter().enumerate() {
        let number = selected
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let record =
            load_part(state, upload, number)?.ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let part = record.value.part;
        let data_len = model::binary::checked_u32_len(part.data.len(), "multipart part data key")
            .map_err(error)?;
        publication_hash.update(number.to_be_bytes());
        publication_hash.update(data_len.to_be_bytes());
        publication_hash.update(part.data.as_bytes());
        publication_hash.update(part.bytes.to_be_bytes());
        composite.validate_and_push(selected, &part, number, index + 1 == parts.len())?;
    }
    let etag = composite.finish(mpu_object_size)?;
    Ok((etag, publication_hash.finalize().into()))
}

fn verify_full_checksums(
    state: &Arc<crate::server::State>,
    upload: &mut Upload,
    id: &str,
    parts: &Arc<Vec<CompletedPart>>,
    request_checksums: &RequestChecksums,
) -> S3Result<()> {
    if !needs_full_checksums(
        upload.session.checksum_algorithm.as_deref(),
        request_checksums,
    ) {
        return Ok(());
    }
    upload.session.metadata.checksums = full_checksums(&mut PartsReader::new(
        state.clone(),
        id.to_owned(),
        upload.dataset,
        parts.clone(),
    ))?;
    request_checksums.verify_full(&upload.session.metadata.checksums)
}

fn resolve_condition(
    state: &crate::server::State,
    upload: &Upload,
    dataset: model::DatasetId,
    key: &str,
    if_match: Option<&ETagCondition>,
    if_none_match: Option<&ETagCondition>,
) -> S3Result<Frozen> {
    if let Some(web) = &upload.web {
        return Ok(match web.expected {
            Some(version) => Frozen::Version(version),
            None => Frozen::Missing,
        });
    }
    freeze(state, dataset, key, if_match, if_none_match)
}

fn commit_and_publish(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    ctx: NativeCompleteContext,
    etag: String,
    publication_signature: [u8; 32],
    condition: Frozen,
) -> S3Result<(String, BTreeMap<String, String>)> {
    if state.storage.publication().is_none() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Durable publication receiver required"
        ));
    }
    upload.value.session.metadata.etag = etag;
    upload.value.session.metadata.modified = now();
    upload.value.phase = Phase::Completing {
        signature: ctx.signature.clone(),
        condition: condition.clone(),
        publication_signature,
    };
    upload.value.session.touched = now();
    save_upload(state, upload, &[])?;
    let request = publication_request(&upload.value, publication_signature, &condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
    let object = receiver
        .put_object_once(
            &request,
            &mut PartsReader::new(state.clone(), ctx.id, upload.value.dataset, ctx.parts),
        )
        .map_err(error)?;
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, ctx.signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn finish(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    signature: String,
    generation: u64,
) -> S3Result<()> {
    upload.value.session.completed = Some(Completion {
        signature,
        etag: upload.value.session.metadata.etag.clone(),
        generation,
    });
    upload.value.phase = Phase::Done;
    upload.value.session.touched = now();
    let index = index_key(&upload.value);
    let dataset_index = dataset_key(&upload.value);
    let work = contracts::StateMutation {
        key: format!("g/{}", upload.value.id),
        condition: contracts::StateCondition::Any,
        value: Some(upload.value.id.as_bytes().to_vec()),
    };
    save_upload(state, upload, &[remove(index), remove(dataset_index), work])?;
    let _ = quota::reap_upload(state, &upload.value.id, &mut 32);
    Ok(())
}

fn freeze(
    state: &crate::server::State,
    dataset: model::DatasetId,
    key: &str,
    if_match: Option<&ETagCondition>,
    if_none: Option<&ETagCondition>,
) -> S3Result<Frozen> {
    match state.storage.head_object(dataset, key) {
        Ok(object) => {
            let etag = ETag::Strong(read_meta(&object)?.etag);
            if if_match.is_some_and(|condition| !condition_matches(condition, &etag))
                || if_none.is_some_and(|condition| condition_matches(condition, &etag))
            {
                return Err(s3s::s3_error!(PreconditionFailed));
            }
            Ok(Frozen::Version(object.version.0))
        }
        Err(model::Error::NotFound) => {
            if if_match.is_some() {
                Err(s3s::s3_error!(PreconditionFailed))
            } else {
                Ok(Frozen::Missing)
            }
        }
        Err(failure) => Err(error(failure)),
    }
}

fn publication_request(
    upload: &Upload,
    signature: [u8; 32],
    condition: &Frozen,
) -> S3Result<model::PublicationRequest> {
    let mut hash = sha2::Sha256::new();
    hash.update(b"gamja/s3/multipart/publication-id/v1\0");
    hash.update(upload.dataset.to_be_bytes());
    let upload_id_len =
        model::binary::checked_u32_len(upload.id.len(), "multipart upload id").map_err(error)?;
    hash.update(upload_id_len.to_be_bytes());
    hash.update(upload.id.as_bytes());
    Ok(model::PublicationRequest {
        dataset_id: model::DatasetId(upload.dataset),
        key: upload.session.key.clone(),
        request_id: model::ChunkId(hash.finalize().into()),
        signature: model::ChunkId(signature),
        condition: condition.condition(),
        application_metadata: encode_meta(&upload.session.metadata)?,
    })
}
