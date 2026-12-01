use model::MutexExt;
use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{NewSessionParams, create_output, new_session, validate_create_request};
use super::{records::*, *};
use crate::{Gateway, authentication::authorize, object::now, server::spool::random_id};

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
    let metadata = req.input.metadata.unwrap_or_default();
    let content_encoding = validate_create_request(
        &req.headers,
        &req.input.key,
        req.input.content_encoding.as_deref(),
        &metadata,
    )?;
    let _lock = gateway.state.create_lock.lock().await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let content_type = req.input.content_type;
    let checksum_algorithm = req.input.checksum_algorithm;
    let (bucket, key, id) = gateway
        .blocking(move || {
            let _request_lease = request_lease;
            let id = random_id()?;
            let session = new_session(NewSessionParams {
                bucket: bucket.clone(),
                key: key.clone(),
                owner: principal,
                created: now(),
                content_type,
                content_encoding,
                metadata,
                checksum_algorithm,
            });
            let upload = Upload {
                id: id.clone(),
                web,
                dataset: dataset.0,
                sequence: 0,
                session,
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
    Ok(create_output(bucket, key, id))
}

pub(crate) async fn abort(
    gateway: &Gateway,
    req: S3Request<AbortMultipartUploadInput>,
) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    crate::server::spool::safe_id(&req.input.upload_id)?;
    let lock = gateway.state.upload_locks[stripe(&req.input.upload_id)]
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
            mark_aborting(&state, &mut upload)?;
            // A durable abort is visible immediately; bounded reclamation may continue in maintenance.
            let _ = quota::reap_upload(&state, &req.input.upload_id, &mut 32);
            Ok(())
        })
        .await?;
    Ok(S3Response::new(AbortMultipartUploadOutput::default()))
}

impl Gateway {
    pub async fn cleanup_multipart(&self) -> model::Result<usize> {
        let state = self.state.clone();
        self.blocking(move || cleanup_state(&state))
            .await
            .map_err(|error| model::Error::Backend(Box::new(error)))
    }
}

/// Caller owns a storage-worker permit. The listener must never wait for this scan.
pub(crate) fn cleanup_state(state: &crate::server::State) -> S3Result<usize> {
    cleanup(state, 128)
}

fn cleanup(state: &crate::server::State, limit: usize) -> S3Result<usize> {
    let mut remaining = limit.clamp(1, 128);
    let mut removed = 0;
    let (pending_after, gc_after, ttl_after) = state.cleanup_cursors.lock_or_recover().clone();
    recover_pending_intents(state, pending_after.as_deref(), &mut remaining)?;
    if remaining == 0 {
        return Ok(removed);
    }
    removed += reap_gc_jobs(state, gc_after.as_deref(), &mut remaining)?;
    if remaining == 0 {
        return Ok(removed);
    }
    removed += expire_stale_uploads(state, ttl_after.as_deref(), &mut remaining)?;
    Ok(removed)
}

fn mark_aborting(state: &crate::server::State, upload: &mut Loaded<Upload>) -> S3Result<()> {
    if matches!(upload.value.phase, Phase::Aborting) {
        return Ok(());
    }
    upload.value.phase = Phase::Aborting;
    let index = index_key(&upload.value);
    let dataset_index = dataset_key(&upload.value);
    let work = contracts::StateMutation {
        key: format!("g/{}", upload.value.id),
        condition: contracts::StateCondition::Any,
        value: Some(upload.value.id.as_bytes().to_vec()),
    };
    save_upload(state, upload, &[remove(index), remove(dataset_index), work])
}

fn recover_pending_intents(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<()> {
    let pending = state
        .config
        .persistent_state
        .records
        .list("q/", after, (*remaining).min(64))
        .map_err(error)?;
    for key in &pending.keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Some(intent) = load::<Intent>(state, key)? else {
            continue;
        };
        let Ok(_lock) = state.upload_locks[stripe(&intent.value.upload)].try_lock() else {
            continue;
        };
        quota::recover_intent(state, key)?;
    }
    state.cleanup_cursors.lock_or_recover().0 = pending.next_cursor;
    Ok(())
}

fn reap_gc_jobs(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<usize> {
    let jobs = state
        .config
        .persistent_state
        .records
        .list("g/", after, (*remaining).min(32))
        .map_err(error)?;
    let mut removed = 0;
    for key in &jobs.keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let id = key
            .strip_prefix("g/")
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        crate::server::spool::safe_id(id)?;
        let Ok(_lock) = state.upload_locks[stripe(id)].try_lock() else {
            continue;
        };
        if quota::reap_upload(state, id, remaining)? {
            removed += 1;
        }
    }
    state.cleanup_cursors.lock_or_recover().1 = jobs.next_cursor;
    Ok(removed)
}

fn expire_stale_uploads(
    state: &crate::server::State,
    after: Option<&str>,
    remaining: &mut usize,
) -> S3Result<usize> {
    let expired = state
        .config
        .persistent_state
        .records
        .list("t/", after, (*remaining).min(64))
        .map_err(error)?;
    let cutoff = now().saturating_sub(state.config.multipart_ttl.as_secs());
    let mut removed = 0;
    let mut last = None;
    let mut future = false;
    for key in &expired.keys {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        last = Some(key.clone());
        let (touched, id) = parse_ttl_key(key)?;
        if touched > cutoff {
            future = true;
            break;
        }
        let Ok(_lock) = state.upload_locks[stripe(id)].try_lock() else {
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
        mark_aborting(state, &mut upload)?;
        if quota::reap_upload(state, id, remaining)? {
            removed += 1;
        }
    }
    state.cleanup_cursors.lock_or_recover().2 = if future || expired.next_cursor.is_none() {
        None
    } else {
        last
    };
    Ok(removed)
}

fn parse_ttl_key(key: &str) -> S3Result<(u64, &str)> {
    let mut fields = key.split('/');
    if fields.next() != Some("t") {
        return Err(s3s::s3_error!(InternalError));
    }
    let touched = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let id = fields.next().ok_or_else(|| s3s::s3_error!(InternalError))?;
    crate::server::spool::safe_id(id)?;
    Ok((touched, id))
}
