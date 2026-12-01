use super::{
    common::{
        ListPartsPage, ListUploadsPage, MAX_PART_NUMBER, list_parts_output, list_uploads_output,
        part_dto, upload_dto, validate_list_parts_bounds, validate_list_uploads_request,
    },
    part::{StoredPart, part_path},
    session::{Session, load_session},
};
use crate::{
    Gateway,
    authentication::authorize,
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
    let (marker, max) =
        validate_list_parts_bounds(req.input.part_number_marker, req.input.max_parts)?;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone(), id.clone());
    let (parts, is_truncated, next_marker) = gateway
        .blocking(move || {
            let (dir, session) = load_session(&state, &id, &bucket, &key, &principal)?;
            if session.completed.is_some() {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let mut parts = Vec::new();
            let mut more = false;
            for number in marker + 1..=MAX_PART_NUMBER {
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
                parts.push(part_dto(part));
            }
            let next = parts.last().and_then(|part| part.part_number);
            Ok((parts, more, next))
        })
        .await?;
    Ok(list_parts_output(ListPartsPage {
        bucket: response.0,
        key: response.1,
        upload_id: response.2,
        marker,
        max_parts: max,
        parts,
        is_truncated,
        next_marker,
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
    let max = validate_list_uploads_request(&req)?;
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
                candidates.insert(order, upload_dto(session.key, id, session.created));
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
    Ok(list_uploads_output(ListUploadsPage {
        bucket: response_bucket,
        prefix: response_prefix,
        max_uploads: max,
        uploads,
        next,
        key_marker: req.input.key_marker,
        upload_id_marker: req.input.upload_id_marker,
    }))
}
