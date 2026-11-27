use super::complete::Completion;
use crate::{Gateway, authentication::authorize};
use crate::{
    object::{ObjectMeta, now, reject_unsupported_headers, validate_metadata},
    server::{
        State,
        spool::{internal, load_json, random_id, safe_id, sync_dir},
    },
};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};
#[derive(Serialize, Deserialize)]
pub(super) struct Session {
    pub(super) version: u8,
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) owner: String,
    pub(super) created: u64,
    pub(super) touched: u64,
    pub(super) metadata: ObjectMeta,
    pub(super) completed: Option<Completion>,
    #[serde(default)]
    pub(super) checksum_algorithm: Option<String>,
}
pub(super) fn directory(state: &State, id: &str) -> S3Result<PathBuf> {
    safe_id(id)?;
    Ok(state.config.multipart_dir.join("uploads").join(id))
}
pub(super) fn stripe(id: &str) -> usize {
    id.bytes().fold(0usize, |value, byte| {
        value.wrapping_mul(31).wrapping_add(byte as usize)
    }) % 64
}
pub(super) fn load_session(
    state: &State,
    id: &str,
    bucket: &str,
    key: &str,
    owner: &str,
) -> S3Result<(PathBuf, Session)> {
    let dir = directory(state, id)?;
    let session: Session = load_json(&dir.join("state.json"))?;
    if session.version != 1
        || session.bucket != bucket
        || session.key != key
        || session.owner != owner
    {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok((dir, session))
}
pub(super) fn remove_upload(state: &State, dir: &Path) -> S3Result<()> {
    for entry in fs::read_dir(dir).map_err(internal)? {
        let entry = entry.map_err(internal)?;
        if !entry.file_type().map_err(internal)?.is_file() {
            return Err(s3s::s3_error!(InternalError));
        }
        state.quota.remove(&entry.path())?;
    }
    fs::remove_dir(dir).map_err(internal)?;
    let parent = dir.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
    sync_dir(parent)
}
pub(crate) async fn create(
    gateway: &Gateway,
    req: S3Request<CreateMultipartUploadInput>,
) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::create(gateway, req).await;
    }
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let content_encoding = crate::object::encoding::request(
        req.input.content_encoding.as_deref(),
        &req.headers,
        false,
    )?;
    let owner = principal.clone();
    let metadata = req.input.metadata.unwrap_or_default();
    validate_metadata(&metadata)?;
    if req.input.key.len() > 4096 || req.input.key.is_empty() {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let _lock = gateway.state.create_lock.lock().await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let (bucket, key, id) = gateway
        .blocking(move || {
            let count = fs::read_dir(state.config.multipart_dir.join("uploads"))
                .map_err(internal)?
                .take(state.config.max_multipart_uploads + 1)
                .count();
            if count >= state.config.max_multipart_uploads {
                return Err(s3s::s3_error!(SlowDown, "Too many multipart uploads"));
            }
            let id = random_id()?;
            let dir = directory(&state, &id)?;
            fs::create_dir(&dir).map_err(internal)?;
            let created = now();
            let session = Session {
                version: 1,
                bucket: bucket.clone(),
                key: key.clone(),
                owner,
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
            };
            if let Err(error) = state.quota.save_json(&dir.join("state.json"), &session) {
                let _ = remove_upload(&state, &dir);
                return Err(error);
            }
            let parent = dir.parent().ok_or_else(|| s3s::s3_error!(InternalError))?;
            sync_dir(parent)?;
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
    if gateway.state.config.persistent_state.is_some() {
        return super::native::abort(gateway, req).await;
    }
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let id = req.input.upload_id;
    safe_id(&id)?;
    let lock = gateway.state.upload_locks[stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let (dir, session) =
                load_session(&state, &id, &req.input.bucket, &req.input.key, &principal)?;
            if session.completed.is_some() {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            remove_upload(&state, &dir)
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
pub(crate) fn cleanup_state(state: &State) -> S3Result<usize> {
    if state.config.persistent_state.is_some() {
        return super::native::cleanup(state, 128);
    }
    let mut removed = 0;
    for entry in fs::read_dir(state.config.multipart_dir.join("uploads")).map_err(internal)? {
        let entry = entry.map_err(internal)?;
        if !entry.file_type().map_err(internal)?.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        if safe_id(&id).is_err() {
            continue;
        }
        let Ok(_lock) = state.upload_locks[stripe(&id)].try_lock() else {
            continue;
        };
        let session: Session = load_json(&entry.path().join("state.json"))?;
        if now().saturating_sub(session.touched) > state.config.multipart_ttl.as_secs() {
            remove_upload(state, &entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}
