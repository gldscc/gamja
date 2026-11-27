use std::collections::HashMap;

use base64::Engine;
use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::{records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{now, reject_unsupported_headers, validate_body},
    server::spool::{random_id, safe_id},
};

pub(crate) async fn upload(
    gateway: &Gateway,
    req: S3Request<UploadPartInput>,
) -> S3Result<S3Response<UploadPartOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    crate::object::encoding::part(&req.headers, req.trailing_headers.is_some())?;
    if !(1..=10000).contains(&req.input.part_number) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    safe_id(&req.input.upload_id)?;
    // Recover a prior unacknowledged reservation before accepting another potentially large body.
    let prelock = gateway.state.upload_locks[super::super::session::stripe(&req.input.upload_id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let pre = (
        req.input.upload_id.clone(),
        req.input.bucket.clone(),
        req.input.key.clone(),
        principal.clone(),
    );
    gateway
        .blocking(move || {
            let _lock = prelock;
            let upload = load_upload(&state, &pre.0, &pre.1, &pre.2, &pre.3)?;
            if upload
                .value
                .web
                .as_ref()
                .is_some_and(|w| w.completion.is_some())
                || !matches!(upload.value.phase, Phase::Open)
            {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            quota::recover_inflight(&state, &upload)?;
            Ok(())
        })
        .await?;
    let mut spool = gateway.spool_body(req.input.body, &req.headers).await?;
    if req
        .input
        .content_length
        .is_some_and(|length| length < 0 || length as u64 != spool.bytes)
    {
        return Err(s3s::s3_error!(IncompleteBody));
    }
    validate_body(&spool, &req.headers, req.trailing_headers)?;
    let etag = hex::encode(spool.md5);
    let bytes = spool.bytes;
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
    let output = checksums.clone();
    let response_etag = etag.clone();
    let id = req.input.upload_id;
    let lock = gateway.state.upload_locks[super::super::session::stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let mut upload =
                load_upload(&state, &id, &req.input.bucket, &req.input.key, &principal)?;
            if !matches!(upload.value.phase, Phase::Open) || upload.value.inflight.is_some() {
                return Err(s3s::s3_error!(OperationAborted));
            }
            let key = part_key(&id, req.input.part_number);
            let previous = load_part(&state, &upload.value, req.input.part_number)?;
            if previous.as_ref().is_some_and(|old| {
                old.value.part.bytes == bytes
                    && old.value.part.etag == etag
                    && old.value.part.checksums.get("sha256") == checksums.get("sha256")
            }) {
                return Ok(());
            }
            let intent_id = random_id()?;
            let data = random_id()?;
            let charge = bytes
                .checked_add(PART_CHARGE)
                .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
            let intent = Intent {
                id: intent_id.clone(),
                upload: id.clone(),
                part: req.input.part_number,
                dataset: upload.value.dataset,
                new_data: data.clone(),
                new_charge: charge,
                old_data: previous.as_ref().map(|old| old.value.part.data.clone()),
                old_charge: previous
                    .as_ref()
                    .map(|old| old.value.part.bytes + PART_CHARGE)
                    .unwrap_or(0),
                published: false,
            };
            upload.value.inflight = Some(intent_id.clone());
            upload.value.sequence = upload
                .value
                .sequence
                .checked_add(1)
                .ok_or_else(|| s3s::s3_error!(InternalError))?;
            state.quota.reserve(PART_CHARGE)?;
            let reserved = [
                replacement(upload_key(&id), &upload.bytes, Some(encode(&upload.value)?)),
                missing(intent_key(&id, &intent_id), encode(&intent)?),
            ];
            if let Err(failure) = quota::update(&state, 0, charge as i128, &reserved) {
                state.quota.release(PART_CHARGE);
                return Err(failure);
            }
            // Once durable reservation exists, Drop must not refund a possibly committed private body.
            spool.handoff();
            let mut input = spool.reader()?;
            let payload = native(&state)?
                .parts
                .put_object(
                    model::DatasetId(upload.value.dataset),
                    &data_key(&id, &data),
                    &mut input,
                    model::ObjectCondition::Missing,
                    &[],
                )
                .map_err(error)?;
            if payload.size != bytes {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Private part length mismatch"
                ));
            }
            let mut reserved_upload = load::<Upload>(&state, &upload_key(&id))?
                .ok_or_else(|| s3s::s3_error!(InternalError))?;
            if reserved_upload.value.inflight.as_deref() != Some(&intent_id)
                || !matches!(reserved_upload.value.phase, Phase::Open)
            {
                return Err(s3s::s3_error!(OperationAborted));
            }
            let persisted_intent = load::<Intent>(&state, &intent_key(&id, &intent_id))?
                .ok_or_else(|| s3s::s3_error!(InternalError))?;
            let mut intent = persisted_intent.value;
            intent.published = true;
            let record = PartRecord {
                dataset: upload.value.dataset,
                part: StoredPart {
                    version: 1,
                    number: req.input.part_number,
                    data,
                    bytes,
                    etag,
                    modified: now(),
                    checksums,
                },
            };
            let part_change = match &previous {
                Some(old) => replacement(key, &old.bytes, Some(encode(&record)?)),
                None => missing(key, encode(&record)?),
            };
            reserved_upload.value.inflight = None;
            reserved_upload.value.session.touched = now();
            save_upload(
                &state,
                &mut reserved_upload,
                &[
                    part_change,
                    replacement(
                        intent_key(&id, &intent_id),
                        &persisted_intent.bytes,
                        Some(encode(&intent)?),
                    ),
                ],
            )?;
            let _ = quota::recover_intent(&state, &intent_key(&id, &intent_id));
            Ok(())
        })
        .await?;
    Ok(S3Response::new(UploadPartOutput {
        e_tag: Some(ETag::Strong(response_etag)),
        checksum_crc32: output.get("crc32").cloned(),
        checksum_crc32c: output.get("crc32c").cloned(),
        checksum_crc64nvme: output.get("crc64nvme").cloned(),
        checksum_md5: output.get("md5").cloned(),
        checksum_sha256: output.get("sha256").cloned(),
        ..Default::default()
    }))
}
