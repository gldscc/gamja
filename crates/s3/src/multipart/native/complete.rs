use std::sync::Arc;

use md5::{Digest, Md5};
use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::{reader::PartsReader, records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{
        CompletionMarker, condition_matches, encode_meta, full_checksums, now, read_meta,
        reject_unsupported_headers,
    },
};

pub(crate) async fn complete(
    gateway: &Gateway,
    req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let web_memory = req.extensions.get::<super::web::Memory>().cloned();
    let request_lease = crate::authentication::lease(&req);
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = Arc::new(
        req.input
            .multipart_upload
            .and_then(|upload| upload.parts)
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?,
    );
    if parts.is_empty() || parts.len() > 10000 {
        return Err(s3s::s3_error!(InvalidPart));
    }
    let (signature, legacy_signature) = signature(
        &parts,
        &[
            &req.input.checksum_crc32,
            &req.input.checksum_crc32c,
            &req.input.checksum_crc64nvme,
            &req.input.checksum_md5,
            &req.input.checksum_sha256,
        ],
    )?;
    let id = req.input.upload_id;
    crate::server::spool::safe_id(&id)?;
    let lock = gateway.state.upload_locks[super::super::session::stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone());
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            let _web_memory = web_memory;
            let _request_lease = request_lease;
            let mut upload = load_upload(&state, &id, &bucket, &key, &principal)?;
            let old_signature = upload
                .value
                .session
                .completed
                .as_ref()
                .map(|value| value.signature.as_str())
                .or(match &upload.value.phase {
                    Phase::Completing { signature, .. } => Some(signature.as_str()),
                    _ => None,
                });
            let signature = if old_signature.is_some_and(|value| value.len() == 32) {
                legacy_signature
            } else {
                signature
            };
            if matches!(upload.value.phase, Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            if let Some(completed) = &upload.value.session.completed {
                if completed.signature != signature {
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
                if previous != &signature {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                let object = if let Some(publication_signature) = publication_signature {
                    let request =
                        publication_request(&upload.value, *publication_signature, condition)?;
                    let receiver = state.storage.publication().ok_or_else(|| {
                        s3s::s3_error!(NotImplemented, "Durable publication receiver required")
                    })?;
                    // Query before constructing/reading parts: acknowledged results outlive part cleanup and current namespace contents.
                    match receiver.lookup_publication(&request).map_err(error)? {
                        Some(object) => object,
                        None => receiver
                            .put_object_once(
                                &request,
                                &mut PartsReader::new(
                                    state.clone(),
                                    id.clone(),
                                    upload.value.dataset,
                                    parts.clone(),
                                ),
                            )
                            .map_err(error)?,
                    }
                } else {
                    // Old marker-only records can be reconciled only while their original target remains visible.
                    let object = state.storage.head_object(dataset, &key).map_err(|_| {
                        s3s::s3_error!(
                            ServiceUnavailable,
                            "Legacy completion outcome requires reconciliation"
                        )
                    })?;
                    if !read_meta(&object)?
                        .completion
                        .as_ref()
                        .is_some_and(|marker| marker.upload == id && marker.signature == signature)
                    {
                        return Err(s3s::s3_error!(
                            ServiceUnavailable,
                            "Legacy completion has no durable receiver result"
                        ));
                    }
                    object
                };
                upload.value.session.metadata = read_meta(&object)?;
                finish(&state, &mut upload, signature, object.generation)?;
                return Ok((
                    upload.value.session.metadata.etag,
                    upload.value.session.metadata.checksums,
                ));
            }
            if upload.value.inflight.is_some() {
                quota::recover_inflight(&state, &upload)?;
                upload = load_upload(&state, &id, &bucket, &key, &upload.value.session.owner)?;
            }
            let mut total = 0u64;
            let mut composite = Md5::new();
            let mut publication_hash = sha2::Sha256::new();
            publication_hash.update(b"gamja/s3/multipart/immutable-input/v1\0");
            publication_hash.update(signature.as_bytes());
            for (index, selected) in parts.iter().enumerate() {
                let number = selected.part_number.unwrap();
                let record = load_part(&state, &upload.value, number)?
                    .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
                let part = record.value.part;
                publication_hash.update(number.to_be_bytes());
                publication_hash.update((part.data.len() as u32).to_be_bytes());
                publication_hash.update(part.data.as_bytes());
                publication_hash.update(part.bytes.to_be_bytes());
                if selected.e_tag.as_ref().and_then(ETag::as_strong) != Some(part.etag.as_str()) {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                for (name, expected) in [
                    ("crc32", selected.checksum_crc32.as_ref()),
                    ("crc32c", selected.checksum_crc32c.as_ref()),
                    ("crc64nvme", selected.checksum_crc64nvme.as_ref()),
                    ("md5", selected.checksum_md5.as_ref()),
                    ("sha256", selected.checksum_sha256.as_ref()),
                ] {
                    if let Some(expected) = expected
                        && part.checksums.get(name) != Some(expected)
                    {
                        return Err(s3s::s3_error!(InvalidPart));
                    }
                }
                if selected.checksum_sha1.is_some()
                    || selected.checksum_sha512.is_some()
                    || selected.checksum_xxhash64.is_some()
                    || selected.checksum_xxhash3.is_some()
                    || selected.checksum_xxhash128.is_some()
                {
                    return Err(s3s::s3_error!(NotImplemented));
                }
                if index + 1 < parts.len() && part.bytes < 5 * 1024 * 1024 {
                    return Err(s3s::s3_error!(EntityTooSmall));
                }
                total = total
                    .checked_add(part.bytes)
                    .filter(|bytes| *bytes <= state.config.max_object_bytes)
                    .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
                composite.update(hex::decode(part.etag).map_err(crate::server::spool::internal)?);
            }
            if req
                .input
                .mpu_object_size
                .is_some_and(|bytes| bytes < 0 || bytes as u64 != total)
            {
                return Err(s3s::s3_error!(InvalidRequest));
            }
            if upload.value.session.checksum_algorithm.is_some()
                || req.input.checksum_crc32.is_some()
                || req.input.checksum_crc32c.is_some()
                || req.input.checksum_crc64nvme.is_some()
                || req.input.checksum_md5.is_some()
                || req.input.checksum_sha256.is_some()
            {
                upload.value.session.metadata.checksums = full_checksums(&mut PartsReader::new(
                    state.clone(),
                    id.clone(),
                    upload.value.dataset,
                    parts.clone(),
                ))?;
                for (name, expected) in [
                    ("crc32", req.input.checksum_crc32.as_ref()),
                    ("crc32c", req.input.checksum_crc32c.as_ref()),
                    ("crc64nvme", req.input.checksum_crc64nvme.as_ref()),
                    ("md5", req.input.checksum_md5.as_ref()),
                    ("sha256", req.input.checksum_sha256.as_ref()),
                ] {
                    if let Some(expected) = expected
                        && upload.value.session.metadata.checksums.get(name) != Some(expected)
                    {
                        return Err(s3s::s3_error!(BadDigest));
                    }
                }
            }
            let condition = if let Some(web) = &upload.value.web {
                match web.expected {
                    Some(version) => Frozen::Version(version),
                    None => Frozen::Missing,
                }
            } else {
                freeze(
                    &state,
                    dataset,
                    &key,
                    req.input.if_match.as_ref(),
                    req.input.if_none_match.as_ref(),
                )?
            };
            upload.value.session.metadata.etag =
                format!("{}-{}", hex::encode(composite.finalize()), parts.len());
            upload.value.session.metadata.completion = Some(CompletionMarker {
                upload: id.clone(),
                signature: signature.clone(),
            });
            upload.value.session.metadata.modified = now();
            let publication_signature: [u8; 32] = publication_hash.finalize().into();
            if state.storage.publication().is_none() {
                return Err(s3s::s3_error!(
                    NotImplemented,
                    "Durable publication receiver required"
                ));
            }
            upload.value.phase = Phase::Completing {
                signature: signature.clone(),
                condition: condition.clone(),
                publication_signature: Some(publication_signature),
            };
            upload.value.session.touched = now();
            save_upload(&state, &mut upload, &[])?;
            let request = publication_request(&upload.value, publication_signature, &condition)?;
            let receiver = state
                .storage
                .publication()
                .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
            let object = receiver
                .put_object_once(
                    &request,
                    &mut PartsReader::new(state.clone(), id.clone(), upload.value.dataset, parts),
                )
                .map_err(error)?;
            upload.value.session.metadata = read_meta(&object)?;
            finish(&state, &mut upload, signature, object.generation)?;
            Ok((
                upload.value.session.metadata.etag,
                upload.value.session.metadata.checksums,
            ))
        })
        .await?;
    Ok(S3Response::new(CompleteMultipartUploadOutput {
        bucket: Some(response.0),
        key: Some(response.1),
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: checksums.get("crc32").cloned(),
        checksum_crc32c: checksums.get("crc32c").cloned(),
        checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
        checksum_md5: checksums.get("md5").cloned(),
        checksum_sha256: checksums.get("sha256").cloned(),
        checksum_type: (!checksums.is_empty())
            .then(|| ChecksumType::from("FULL_OBJECT".to_owned())),
        ..Default::default()
    }))
}

fn finish(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    signature: String,
    generation: u64,
) -> S3Result<()> {
    upload.value.session.completed = Some(super::super::complete::Completion {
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
fn signature(parts: &[CompletedPart], checksums: &[&Option<String>]) -> S3Result<(String, String)> {
    let mut hash = sha2::Sha256::new();
    let mut legacy = Md5::new();
    let mut update = |bytes: &[u8]| {
        hash.update(bytes);
        legacy.update(bytes);
    };
    let mut previous = 0;
    for part in parts {
        let number = part
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        if number <= previous || number > 10000 {
            return Err(s3s::s3_error!(InvalidPartOrder));
        }
        previous = number;
        let etag = part
            .e_tag
            .as_ref()
            .and_then(ETag::as_strong)
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        update(&number.to_be_bytes());
        update(etag.as_bytes());
        for value in [
            &part.checksum_crc32,
            &part.checksum_crc32c,
            &part.checksum_crc64nvme,
            &part.checksum_md5,
            &part.checksum_sha256,
        ] {
            update(value.as_deref().unwrap_or("").as_bytes());
            update(&[0]);
        }
    }
    for value in checksums {
        update(value.as_deref().unwrap_or("").as_bytes());
        update(&[0]);
    }
    Ok((hex::encode(hash.finalize()), hex::encode(legacy.finalize())))
}

fn publication_request(
    upload: &Upload,
    signature: [u8; 32],
    condition: &Frozen,
) -> S3Result<model::PublicationRequest> {
    let mut hash = sha2::Sha256::new();
    hash.update(b"gamja/s3/multipart/publication-id/v1\0");
    hash.update(upload.dataset.to_be_bytes());
    hash.update((upload.id.len() as u32).to_be_bytes());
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
