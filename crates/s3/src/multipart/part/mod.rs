use super::session::{load_session, stripe};
use crate::{Gateway, authentication::authorize};
use crate::{
    object::{now, reject_unsupported_headers, validate_body},
    server::spool::{load_json, random_id, safe_id},
};
use base64::Engine;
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
    if part.version != 1 || !(1..=10000).contains(&part.number) {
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
    reject_unsupported_headers(&req.headers)?;
    crate::object::encoding::part(&req.headers, req.trailing_headers.is_some())?;
    if !(1..=10000).contains(&req.input.part_number) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    safe_id(&req.input.upload_id)?;
    let spool = gateway.spool_body(req.input.body, &req.headers).await?;
    if req
        .input
        .content_length
        .is_some_and(|length| length < 0 || length as u64 != spool.bytes)
    {
        return Err(s3s::s3_error!(IncompleteBody));
    }
    validate_body(&spool, &req.headers, req.trailing_headers)?;
    let etag = hex::encode(spool.md5);
    let id = req.input.upload_id;
    let lock = gateway.state.upload_locks[stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let result_etag = etag.clone();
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
    Ok(S3Response::new(UploadPartOutput {
        e_tag: Some(ETag::Strong(result_etag)),
        checksum_crc32: output_checksums.get("crc32").cloned(),
        checksum_crc32c: output_checksums.get("crc32c").cloned(),
        checksum_crc64nvme: output_checksums.get("crc64nvme").cloned(),
        checksum_md5: output_checksums.get("md5").cloned(),
        checksum_sha256: output_checksums.get("sha256").cloned(),
        ..Default::default()
    }))
}
