use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{
    ListPartsPage, ListUploadsPage, MAX_LIST_PAGE, MAX_OBJECT_KEY_BYTES, list_parts_output,
    list_uploads_output, part_dto, upload_dto, validate_list_parts_bounds,
    validate_list_uploads_request,
};
use super::{records::*, *};
use crate::{Gateway, authentication::authorize};

pub(crate) async fn parts(
    gateway: &Gateway,
    req: S3Request<ListPartsInput>,
) -> S3Result<S3Response<ListPartsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    crate::server::safe_id(&req.input.upload_id)?;
    let (marker, max_parts) =
        validate_list_parts_bounds(req.input.part_number_marker, req.input.max_parts)?;
    let max = max_parts as usize;
    let id = req.input.upload_id;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone(), id.clone());
    let (parts, is_truncated, next_marker) = gateway
        .blocking(move || {
            let _lock = lock;
            let upload = load_upload(&state, &id, &bucket, &key, &principal)?;
            if matches!(upload.value.phase, Phase::Done | Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            if max == 0 {
                return Ok((Vec::new(), false, None));
            }
            let page_limit = MAX_LIST_PAGE as usize;
            let page = state
                .config
                .multipart
                .persistent_state
                .records
                .list(
                    &format!("p/{id}/"),
                    Some(&part_key(&id, marker)),
                    (max + 1).min(page_limit),
                )
                .map_err(error)?;
            if page.keys.len() > page_limit {
                return Err(s3s::s3_error!(InternalError));
            }
            let more = page.keys.len() > max || page.next_cursor.is_some();
            let mut parts = Vec::with_capacity(max);
            for key in page.keys.into_iter().take(max) {
                let number = key
                    .rsplit('/')
                    .next()
                    .and_then(|number| number.parse::<i32>().ok())
                    .ok_or_else(|| s3s::s3_error!(InternalError))?;
                let record = load_part(&state, &upload.value, number)?
                    .ok_or_else(|| s3s::s3_error!(InternalError))?;
                if key != part_key(&id, number) {
                    return Err(s3s::s3_error!(InternalError));
                }
                parts.push(part_dto(record.value.part));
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
        max_parts,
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
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let max_uploads = validate_list_uploads_request(&req)?;
    let max = max_uploads as usize;
    let bucket = req.input.bucket;
    let prefix = req.input.prefix.unwrap_or_default();
    let owner = principal.clone();
    let base = index_prefix(&bucket, &owner);
    let search = format!("{}{}", base, prefix.replace('\0', "\0\u{1}"));
    let after = req
        .input
        .key_marker
        .as_ref()
        .map(|key| {
            format!(
                "{}{}{}",
                base,
                ordered_key(key),
                req.input.upload_id_marker.as_deref().unwrap_or("~")
            )
        })
        .filter(|after| after >= &search);
    let req_branch = request_branch_scope()?;
    let state = gateway.state.clone();
    let outbucket = bucket.clone();
    let outprefix = prefix.clone();
    let (uploads, next) = gateway
        .blocking(move || {
            if max == 0 {
                return Ok((Vec::new(), None));
            }
            let page_limit = MAX_LIST_PAGE as usize;
            let page = state
                .config
                .multipart
                .persistent_state
                .records
                .list(&search, after.as_deref(), (max + 1).min(page_limit))
                .map_err(error)?;
            if page.keys.len() > page_limit {
                return Err(s3s::s3_error!(InternalError));
            }
            let more = page.keys.len() > max || page.next_cursor.is_some();
            let mut values = Vec::with_capacity(max);
            let mut last = None;
            for key in page.keys.into_iter().take(max) {
                let (object_key, id) = decode_index(&base, &key)?;
                last = Some((object_key.clone(), id.clone()));
                let Some(upload) = load::<Upload>(&state, &upload_key(&id))? else {
                    continue;
                };
                if index_key(&upload.value) != key
                    || upload.value.session.bucket != bucket
                    || upload.value.session.owner != owner
                    || !object_key.starts_with(&prefix)
                {
                    return Err(s3s::s3_error!(InternalError));
                }
                if upload.value.session.branch != req_branch
                    || !matches!(upload.value.phase, Phase::Open | Phase::Completing { .. })
                {
                    continue;
                }
                values.push(upload_dto(object_key, id, upload.value.session.created));
            }
            Ok((values, if more { last } else { None }))
        })
        .await?;
    Ok(list_uploads_output(ListUploadsPage {
        bucket: outbucket,
        prefix: outprefix,
        max_uploads,
        uploads,
        next,
        key_marker: req.input.key_marker,
        upload_id_marker: req.input.upload_id_marker,
    }))
}

fn decode_index(base: &str, key: &str) -> S3Result<(String, String)> {
    let suffix = key
        .strip_prefix(base)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let mut characters = suffix.chars();
    let mut decoded = String::new();
    loop {
        let character = characters
            .next()
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        if character != '\0' {
            decoded.push(character);
            continue;
        }
        match characters.next() {
            Some('\u{1}') => decoded.push('\0'),
            Some('\0') => break,
            _ => return Err(s3s::s3_error!(InternalError)),
        }
    }
    let id = characters.collect::<String>();
    crate::server::safe_id(&id)?;
    if decoded.len() > MAX_OBJECT_KEY_BYTES {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok((decoded, id))
}
