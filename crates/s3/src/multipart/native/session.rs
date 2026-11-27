use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::{records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{ObjectMeta, now, reject_unsupported_headers, validate_metadata},
    server::spool::random_id,
};

pub(crate) async fn create(
    gateway: &Gateway,
    req: S3Request<CreateMultipartUploadInput>,
) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
    let request_lease = crate::authentication::lease(&req);
    let web = req
        .extensions
        .get::<crate::multipart::web::Identity>()
        .and_then(|i| i.metadata.clone());
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let content_encoding = crate::object::encoding::request(
        req.input.content_encoding.as_deref(),
        &req.headers,
        false,
    )?;
    if req.input.key.is_empty() || req.input.key.len() > 4096 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let metadata = req.input.metadata.unwrap_or_default();
    validate_metadata(&metadata)?;
    let _lock = gateway.state.create_lock.lock().await;
    let state = gateway.state.clone();
    let (bucket, key, id) = gateway
        .blocking(move || {
            let _request_lease = request_lease;
            let id = random_id()?;
            let created = now();
            let bucket = req.input.bucket;
            let key = req.input.key;
            let upload = Upload {
                id: id.clone(),
                web,
                dataset: dataset.0,
                sequence: 0,
                session: Session {
                    version: 1,
                    bucket: bucket.clone(),
                    key: key.clone(),
                    owner: principal.clone(),
                    created,
                    touched: created,
                    metadata: ObjectMeta {
                        version: contracts::object_meta::S3_METADATA_VERSION,
                        etag: String::new(),
                        content_type: req
                            .input
                            .content_type
                            .unwrap_or_else(|| "application/octet-stream".to_owned()),
                        content_encoding,
                        metadata,
                        modified: created,
                        checksums: Default::default(),
                    },
                    completed: None,
                    checksum_algorithm: req
                        .input
                        .checksum_algorithm
                        .map(|algorithm| algorithm.as_str().to_owned()),
                },
                phase: Phase::Open,
                inflight: None,
            };
            let changes = vec![
                missing(upload_key(&id), encode(&upload)?),
                missing(index_key(&upload), id.as_bytes().to_vec()),
                missing(dataset_key(&upload), id.as_bytes().to_vec()),
                missing(ttl_key(&upload), id.as_bytes().to_vec()),
            ];
            state.quota.reserve(SESSION_CHARGE)?;
            if let Err(failure) = quota::update(&state, 1, SESSION_CHARGE as i128, &changes) {
                state.quota.release(SESSION_CHARGE);
                return Err(failure);
            }
            Ok((bucket, key, id))
        })
        .await?;
    Ok(S3Response::new(CreateMultipartUploadOutput {
        bucket: Some(bucket),
        key: Some(key),
        upload_id: Some(id),
        ..Default::default()
    }))
}

pub(crate) async fn abort(
    gateway: &Gateway,
    req: S3Request<AbortMultipartUploadInput>,
) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    crate::server::spool::safe_id(&req.input.upload_id)?;
    let lock = gateway.state.upload_locks[super::super::session::stripe(&req.input.upload_id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let mut upload = load_upload(
                &state,
                &req.input.upload_id,
                &req.input.bucket,
                &req.input.key,
                &principal,
            )?;
            if matches!(upload.value.phase, Phase::Done) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            if !matches!(upload.value.phase, Phase::Aborting) {
                upload.value.phase = Phase::Aborting;
                let index = index_key(&upload.value);
                let dataset_index = dataset_key(&upload.value);
                let work = contracts::StateMutation {
                    key: format!("g/{}", upload.value.id),
                    condition: contracts::StateCondition::Any,
                    value: Some(upload.value.id.as_bytes().to_vec()),
                };
                save_upload(
                    &state,
                    &mut upload,
                    &[remove(index), remove(dataset_index), work],
                )?;
            }
            // A durable abort is visible immediately; bounded reclamation may continue in maintenance.
            let _ = quota::reap_upload(&state, &req.input.upload_id, &mut 32);
            Ok(())
        })
        .await?;
    Ok(S3Response::new(AbortMultipartUploadOutput::default()))
}

pub(crate) fn cleanup(state: &crate::server::State, limit: usize) -> S3Result<usize> {
    let mut remaining = limit.clamp(1, 128);
    let mut removed = 0;
    let (pending_after, gc_after, ttl_after) = state
        .native_cursors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let pending = native(state)?
        .records
        .list("q/", pending_after.as_deref(), remaining.min(64))
        .map_err(error)?;
    for key in &pending.keys {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        let Some(intent) = load::<Intent>(state, key)? else {
            continue;
        };
        let Ok(_lock) =
            state.upload_locks[super::super::session::stripe(&intent.value.upload)].try_lock()
        else {
            continue;
        };
        quota::recover_intent(state, key)?;
    }
    state
        .native_cursors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .0 = pending.next_cursor;
    if remaining == 0 {
        return Ok(removed);
    }
    let jobs = native(state)?
        .records
        .list("g/", gc_after.as_deref(), remaining.min(32))
        .map_err(error)?;
    for key in &jobs.keys {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        let id = key
            .strip_prefix("g/")
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        crate::server::spool::safe_id(id)?;
        let Ok(_lock) = state.upload_locks[super::super::session::stripe(id)].try_lock() else {
            continue;
        };
        if quota::reap_upload(state, id, &mut remaining)? {
            removed += 1;
        }
    }
    state
        .native_cursors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .1 = jobs.next_cursor;
    if remaining == 0 {
        return Ok(removed);
    }
    let expired = native(state)?
        .records
        .list("t/", ttl_after.as_deref(), remaining.min(64))
        .map_err(error)?;
    let cutoff = now().saturating_sub(state.config.multipart_ttl.as_secs());
    let mut last = None;
    let mut future = false;
    for key in &expired.keys {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        last = Some(key.clone());
        let mut fields = key.split('/');
        if fields.next() != Some("t") {
            return Err(s3s::s3_error!(InternalError));
        }
        let touched = fields
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        if touched > cutoff {
            future = true;
            break;
        }
        let id = fields.next().ok_or_else(|| s3s::s3_error!(InternalError))?;
        crate::server::spool::safe_id(id)?;
        let Ok(_lock) = state.upload_locks[super::super::session::stripe(id)].try_lock() else {
            continue;
        };
        let Some(mut upload) = load::<Upload>(state, &upload_key(id))? else {
            continue;
        };
        if upload
            .value
            .web
            .as_ref()
            .is_some_and(|w| w.completion.is_some())
            && !matches!(upload.value.phase, Phase::Done | Phase::Aborting)
        {
            continue;
        }
        if ttl_key(&upload.value) != *key {
            continue;
        }
        if !matches!(upload.value.phase, Phase::Aborting) {
            upload.value.phase = Phase::Aborting;
            let index = index_key(&upload.value);
            let dataset_index = dataset_key(&upload.value);
            let work = contracts::StateMutation {
                key: format!("g/{}", upload.value.id),
                condition: contracts::StateCondition::Any,
                value: Some(upload.value.id.as_bytes().to_vec()),
            };
            save_upload(
                state,
                &mut upload,
                &[remove(index), remove(dataset_index), work],
            )?;
        }
        if quota::reap_upload(state, id, &mut remaining)? {
            removed += 1;
        }
    }
    state
        .native_cursors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .2 = if future || expired.next_cursor.is_none() {
        None
    } else {
        last
    };
    Ok(removed)
}
