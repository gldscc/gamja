use super::{
    part::{StoredPart, part_path},
    session::{Session, load_session},
};
use crate::{Gateway, authentication::authorize};
use crate::{
    object::timestamp,
    server::spool::{internal, load_json, safe_id},
};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use std::{collections::BTreeMap, fs};
pub(crate) async fn parts(
    gateway: &Gateway,
    req: S3Request<ListPartsInput>,
) -> S3Result<S3Response<ListPartsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::parts(gateway, req).await;
    }
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let id = req.input.upload_id;
    safe_id(&id)?;
    let marker = req.input.part_number_marker.unwrap_or(0);
    let max = req.input.max_parts.unwrap_or(1000);
    if !(0..=10000).contains(&marker) || !(0..=1000).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let max = max.min(128);
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone(), id.clone());
    let (parts, more, next) = gateway
        .blocking(move || {
            let (dir, session) = load_session(&state, &id, &bucket, &key, &principal)?;
            if session.completed.is_some() {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let mut parts = Vec::new();
            let mut more = false;
            for number in marker + 1..=10000 {
                let path = part_path(&dir, number);
                if !path.exists() {
                    continue;
                }
                if parts.len() == max as usize {
                    more = true;
                    break;
                }
                let part: StoredPart = load_json(&path)?;
                if part.number != number {
                    return Err(s3s::s3_error!(InternalError));
                }
                parts.push(Part {
                    part_number: Some(number),
                    e_tag: Some(ETag::Strong(part.etag)),
                    size: Some(part.bytes as i64),
                    last_modified: Some(timestamp(part.modified)),
                    checksum_crc32: part.checksums.get("crc32").cloned(),
                    checksum_crc32c: part.checksums.get("crc32c").cloned(),
                    checksum_crc64nvme: part.checksums.get("crc64nvme").cloned(),
                    checksum_md5: part.checksums.get("md5").cloned(),
                    checksum_sha256: part.checksums.get("sha256").cloned(),
                    ..Default::default()
                });
            }
            let next = parts.last().and_then(|part| part.part_number);
            Ok((parts, more, next))
        })
        .await?;
    Ok(S3Response::new(ListPartsOutput {
        bucket: Some(response.0),
        key: Some(response.1),
        upload_id: Some(response.2),
        parts: Some(parts),
        part_number_marker: Some(marker),
        max_parts: Some(max),
        is_truncated: Some(more),
        next_part_number_marker: if more { next } else { None },
        ..Default::default()
    }))
}
pub(crate) async fn uploads(
    gateway: &Gateway,
    req: S3Request<ListMultipartUploadsInput>,
) -> S3Result<S3Response<ListMultipartUploadsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::uploads(gateway, req).await;
    }
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    if req.input.delimiter.is_some() || req.input.encoding_type.is_some() {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let max = req.input.max_uploads.unwrap_or(1000);
    if !(0..=1000).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let max = max.min(128);
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let response_bucket = bucket.clone();
    let prefix = req.input.prefix.unwrap_or_default();
    let response_prefix = prefix.clone();
    let marker = (
        req.input.key_marker.clone().unwrap_or_default(),
        req.input.upload_id_marker.clone().unwrap_or_default(),
    );
    let owner = principal.clone();
    let (uploads, next) = gateway
        .blocking(move || {
            let mut candidates = BTreeMap::new();
            for entry in
                fs::read_dir(state.config.multipart_dir.join("uploads")).map_err(internal)?
            {
                let entry = entry.map_err(internal)?;
                if !entry.file_type().map_err(internal)?.is_dir() {
                    continue;
                }
                let id = entry.file_name().to_string_lossy().into_owned();
                if safe_id(&id).is_err() {
                    continue;
                }
                let session: Session = load_json(&entry.path().join("state.json"))?;
                let order = (session.key.clone(), id.clone());
                if session.bucket != bucket
                    || session.owner != owner
                    || session.completed.is_some()
                    || !session.key.starts_with(&prefix)
                    || order <= marker
                {
                    continue;
                }
                candidates.insert(
                    order,
                    MultipartUpload {
                        key: Some(session.key),
                        upload_id: Some(id),
                        initiated: Some(timestamp(session.created)),
                        ..Default::default()
                    },
                );
                if candidates.len() > max as usize + 1 {
                    candidates.pop_last();
                }
            }
            let more = candidates.len() > max as usize;
            if more {
                candidates.pop_last();
            }
            let next = if more {
                candidates.last_key_value().map(|(key, _)| key.clone())
            } else {
                None
            };
            Ok((candidates.into_values().collect::<Vec<_>>(), next))
        })
        .await?;
    Ok(S3Response::new(ListMultipartUploadsOutput {
        bucket: Some(response_bucket),
        prefix: Some(response_prefix),
        max_uploads: Some(max),
        uploads: Some(uploads),
        is_truncated: Some(next.is_some()),
        next_key_marker: next.as_ref().map(|(key, _)| key.clone()),
        next_upload_id_marker: next.map(|(_, id)| id),
        key_marker: req.input.key_marker,
        upload_id_marker: req.input.upload_id_marker,
        ..Default::default()
    }))
}
