use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::{records::*, *};
use crate::{Gateway, authentication::authorize, object::timestamp};

pub(crate) async fn parts(
    gateway: &Gateway,
    req: S3Request<ListPartsInput>,
) -> S3Result<S3Response<ListPartsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    crate::server::spool::safe_id(&req.input.upload_id)?;
    let marker = req.input.part_number_marker.unwrap_or(0);
    let max = req.input.max_parts.unwrap_or(1000);
    if !(0..=10000).contains(&marker) || !(0..=1000).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let max = max.min(128) as usize;
    let id = req.input.upload_id;
    let lock = gateway.state.upload_locks[super::super::session::stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone(), id.clone());
    let (parts, more, next) = gateway
        .blocking(move || {
            let _lock = lock;
            let upload = load_upload(&state, &id, &bucket, &key, &principal)?;
            if matches!(upload.value.phase, Phase::Done | Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            if max == 0 {
                return Ok((Vec::new(), false, None));
            }
            let page = native(&state)?
                .records
                .list(
                    &format!("p/{id}/"),
                    Some(&part_key(&id, marker)),
                    (max + 1).min(128),
                )
                .map_err(error)?;
            if page.keys.len() > 128 {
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
                let part = record.value.part;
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
        part_number_marker: Some(marker),
        max_parts: Some(max as i32),
        parts: Some(parts),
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
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    if req.input.delimiter.is_some() || req.input.encoding_type.is_some() {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let max = req.input.max_uploads.unwrap_or(1000);
    if !(0..=1000).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let max = max.min(128) as usize;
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
    let state = gateway.state.clone();
    let outbucket = bucket.clone();
    let outprefix = prefix.clone();
    let (uploads, next) = gateway
        .blocking(move || {
            if max == 0 {
                return Ok((Vec::new(), None));
            }
            let page = native(&state)?
                .records
                .list(&search, after.as_deref(), (max + 1).min(128))
                .map_err(error)?;
            if page.keys.len() > 128 {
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
                if !matches!(upload.value.phase, Phase::Open | Phase::Completing { .. }) {
                    continue;
                }
                values.push(MultipartUpload {
                    key: Some(object_key),
                    upload_id: Some(id),
                    initiated: Some(timestamp(upload.value.session.created)),
                    ..Default::default()
                });
            }
            Ok((values, if more { last } else { None }))
        })
        .await?;
    Ok(S3Response::new(ListMultipartUploadsOutput {
        bucket: Some(outbucket),
        prefix: Some(outprefix),
        max_uploads: Some(max as i32),
        uploads: Some(uploads),
        is_truncated: Some(next.is_some()),
        next_key_marker: next.as_ref().map(|(key, _)| key.clone()),
        next_upload_id_marker: next.map(|(_, id)| id),
        key_marker: req.input.key_marker,
        upload_id_marker: req.input.upload_id_marker,
        ..Default::default()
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
    crate::server::spool::safe_id(&id)?;
    if decoded.len() > 4096 {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok((decoded, id))
}
