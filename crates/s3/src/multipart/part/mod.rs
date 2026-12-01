use super::{
    common::{
        MAX_PART_NUMBER, upload_part_output, validate_spooled_part, validate_upload_part_request,
    },
    session::{load_session, stripe},
};
use crate::{
    Gateway,
    authentication::authorize,
    object::now,
    server::spool::{load_json, random_id, safe_id},
};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct StoredPart {
    pub(super) version: u8,
    pub(super) number: i32,
    pub(super) data: String,
    pub(super) bytes: u64,
    pub(super) etag: String,
    pub(super) modified: u64,
    #[serde(default)]
    pub(super) checksums: HashMap<String, String>,
}

pub(super) fn part_path(dir: &Path, number: i32) -> PathBuf {
    dir.join(format!("part-{number:05}.json"))
}

pub(super) fn data_path(dir: &Path, part: &StoredPart) -> S3Result<PathBuf> {
    safe_id(&part.data)?;
    if part.version != 1 || !(1..=MAX_PART_NUMBER).contains(&part.number) {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok(dir.join(format!("data-{}", part.data)))
}

pub(crate) async fn upload(
    gateway: &Gateway,
    req: S3Request<UploadPartInput>,
) -> S3Result<S3Response<UploadPartOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::upload(gateway, req).await;
    }
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    validate_upload_part_request(&req)?;
    let spool = gateway.spool_body(req.input.body, &req.headers).await?;
    let (etag, checksums) = validate_spooled_part(
        &spool,
        req.input.content_length,
        &req.headers,
        req.trailing_headers,
    )?;
    let id = req.input.upload_id;
    let lock = gateway.state.upload_locks[stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let result_etag = etag.clone();
    let output_checksums = checksums.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let (dir, mut session) =
                load_session(&state, &id, &req.input.bucket, &req.input.key, &principal)?;
            if session.completed.is_some() {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let metadata_path = part_path(&dir, req.input.part_number);
            let previous = if metadata_path.exists() {
                Some(load_json::<StoredPart>(&metadata_path)?)
            } else {
                None
            };
            let data = random_id()?;
            let bytes = spool.bytes;
            let modified = now();
            spool.persist(&dir.join(format!("data-{data}")))?;
            let part = StoredPart {
                version: 1,
                number: req.input.part_number,
                data,
                bytes,
                etag,
                modified,
                checksums,
            };
            state.quota.save_json(&metadata_path, &part)?;
            session.touched = modified;
            state.quota.save_json(&dir.join("state.json"), &session)?;
            if let Some(previous) = previous {
                state.quota.remove(&data_path(&dir, &previous)?)?;
            }
            Ok(())
        })
        .await?;
    Ok(upload_part_output(result_etag, &output_checksums))
}
