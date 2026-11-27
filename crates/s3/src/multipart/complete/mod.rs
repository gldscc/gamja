use super::{
    part::{StoredPart, data_path, part_path},
    session::{load_session, stripe},
};
use crate::{Gateway, authentication::authorize};
use crate::{
    object::{full_checksums, now, publish_object, reject_unsupported_headers},
    server::spool::{internal, load_json, safe_id, sync_dir},
};
use md5::{Digest, Md5};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, path::PathBuf};
#[derive(Serialize, Deserialize)]
pub(super) struct Completion {
    pub(super) signature: String,
    pub(super) etag: String,
    pub(super) generation: u64,
}
pub(crate) async fn complete(
    gateway: &Gateway,
    req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::complete(gateway, req).await;
    }
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = req
        .input
        .multipart_upload
        .and_then(|upload| upload.parts)
        .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
    if parts.is_empty() || parts.len() > 10000 {
        return Err(s3s::s3_error!(InvalidPart));
    }
    let expected = gateway
        .check_write_condition(
            dataset,
            &req.input.key,
            req.input.if_match.as_ref(),
            req.input.if_none_match.as_ref(),
        )
        .await?;
    let id = req.input.upload_id;
    safe_id(&id)?;
    let lock = gateway.state.upload_locks[stripe(&id)]
        .clone()
        .lock_owned()
        .await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response_bucket = bucket.clone();
    let response_key = key.clone();
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            let (dir, mut session) = load_session(&state, &id, &bucket, &key, &principal)?;
            let mut signature = Md5::new();
            let mut previous = 0;
            for part in &parts {
                let number = part
                    .part_number
                    .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
                if number <= previous || number > 10000 {
                    return Err(s3s::s3_error!(InvalidPartOrder));
                }
                previous = number;
                let etag = part
                    .e_tag
                    .as_ref()
                    .and_then(ETag::as_strong)
                    .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
                signature.update(number.to_be_bytes());
                signature.update(etag.as_bytes());
                for value in [
                    &part.checksum_crc32,
                    &part.checksum_crc32c,
                    &part.checksum_crc64nvme,
                    &part.checksum_md5,
                    &part.checksum_sha256,
                ] {
                    signature.update(value.as_deref().unwrap_or("").as_bytes());
                    signature.update([0]);
                }
            }
            for value in [
                &req.input.checksum_crc32,
                &req.input.checksum_crc32c,
                &req.input.checksum_crc64nvme,
                &req.input.checksum_md5,
                &req.input.checksum_sha256,
            ] {
                signature.update(value.as_deref().unwrap_or("").as_bytes());
                signature.update([0]);
            }
            let signature = hex::encode(signature.finalize());
            if let Some(completed) = session.completed {
                if completed.signature != signature {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                return Ok((completed.etag, session.metadata.checksums));
            }
            let mut sources = Vec::with_capacity(parts.len());
            let mut total = 0u64;
            let mut digest = Md5::new();
            for (index, part) in parts.iter().enumerate() {
                let number = part
                    .part_number
                    .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
                let stored: StoredPart =
                    load_json(&part_path(&dir, number)).map_err(|_| s3s::s3_error!(InvalidPart))?;
                if stored.number != number
                    || part.e_tag.as_ref().and_then(ETag::as_strong) != Some(stored.etag.as_str())
                {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                for (name, expected) in [
                    ("crc32", part.checksum_crc32.as_ref()),
                    ("crc32c", part.checksum_crc32c.as_ref()),
                    ("crc64nvme", part.checksum_crc64nvme.as_ref()),
                    ("md5", part.checksum_md5.as_ref()),
                    ("sha256", part.checksum_sha256.as_ref()),
                ] {
                    if let Some(expected) = expected
                        && stored.checksums.get(name) != Some(expected)
                    {
                        return Err(s3s::s3_error!(InvalidPart));
                    }
                }
                if part.checksum_sha1.is_some()
                    || part.checksum_sha512.is_some()
                    || part.checksum_xxhash64.is_some()
                    || part.checksum_xxhash3.is_some()
                    || part.checksum_xxhash128.is_some()
                {
                    return Err(s3s::s3_error!(NotImplemented));
                }
                if index + 1 < parts.len() && stored.bytes < 5 * 1024 * 1024 {
                    return Err(s3s::s3_error!(EntityTooSmall));
                }
                total = total
                    .checked_add(stored.bytes)
                    .filter(|total| *total <= state.config.max_object_bytes)
                    .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
                let md5 = hex::decode(&stored.etag).map_err(internal)?;
                if md5.len() != 16 {
                    return Err(s3s::s3_error!(InternalError));
                }
                digest.update(&md5);
                sources.push((data_path(&dir, &stored)?, stored.bytes, stored.etag));
            }
            if req
                .input
                .mpu_object_size
                .is_some_and(|size| size < 0 || size as u64 != total)
            {
                return Err(s3s::s3_error!(InvalidRequest));
            }
            let etag = format!("{}-{}", hex::encode(digest.finalize()), parts.len());
            if session.checksum_algorithm.is_some()
                || req.input.checksum_crc32.is_some()
                || req.input.checksum_crc32c.is_some()
                || req.input.checksum_crc64nvme.is_some()
                || req.input.checksum_md5.is_some()
                || req.input.checksum_sha256.is_some()
            {
                session.metadata.checksums =
                    full_checksums(&mut PartsReader::new(sources.clone()))?;
                for (name, expected) in [
                    ("crc32", req.input.checksum_crc32.as_ref()),
                    ("crc32c", req.input.checksum_crc32c.as_ref()),
                    ("crc64nvme", req.input.checksum_crc64nvme.as_ref()),
                    ("md5", req.input.checksum_md5.as_ref()),
                    ("sha256", req.input.checksum_sha256.as_ref()),
                ] {
                    if let Some(expected) = expected
                        && session.metadata.checksums.get(name) != Some(expected)
                    {
                        return Err(s3s::s3_error!(BadDigest));
                    }
                }
            }
            let mut reader = PartsReader::new(sources);
            session.metadata.etag = etag.clone();
            session.metadata.modified = now();
            let object = publish_object(
                &state,
                dataset,
                &key,
                &mut reader,
                &mut session.metadata,
                expected,
            )?;
            session.completed = Some(Completion {
                signature,
                etag: etag.clone(),
                generation: object.generation,
            });
            session.touched = now();
            state.quota.save_json(&dir.join("state.json"), &session)?;
            for entry in fs::read_dir(&dir).map_err(internal)? {
                let entry = entry.map_err(internal)?;
                if entry.file_name() != "state.json" {
                    state.quota.remove(&entry.path())?;
                }
            }
            sync_dir(&dir)?;
            Ok((etag, session.metadata.checksums))
        })
        .await?;
    Ok(S3Response::new(CompleteMultipartUploadOutput {
        bucket: Some(response_bucket),
        key: Some(response_key),
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: checksums.get("crc32").cloned(),
        checksum_crc32c: checksums.get("crc32c").cloned(),
        checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
        checksum_md5: checksums.get("md5").cloned(),
        checksum_sha256: checksums.get("sha256").cloned(),
        checksum_type: (!checksums.is_empty())
            .then(|| ChecksumType::from("FULL_OBJECT".to_owned())),
        ..Default::default()
    }))
}
struct PartsReader {
    parts: std::vec::IntoIter<(PathBuf, u64, String)>,
    current: Option<fs::File>,
    remaining: u64,
    hasher: Md5,
    etag: String,
}
impl PartsReader {
    fn new(parts: Vec<(PathBuf, u64, String)>) -> Self {
        Self {
            parts: parts.into_iter(),
            current: None,
            remaining: 0,
            hasher: Md5::new(),
            etag: String::new(),
        }
    }
}
impl Read for PartsReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.current.is_some() && self.remaining == 0 {
                let actual = hex::encode(std::mem::take(&mut self.hasher).finalize());
                if actual != self.etag {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Multipart part checksum mismatch",
                    ));
                }
                self.current = None;
            }
            let Some(file) = self.current.as_mut() else {
                let Some((path, length, etag)) = self.parts.next() else {
                    return Ok(0);
                };
                let file = fs::File::open(path)?;
                if file.metadata()?.len() != length {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Multipart part length mismatch",
                    ));
                }
                self.current = Some(file);
                self.remaining = length;
                self.etag = etag;
                continue;
            };
            let count = buffer.len().min(self.remaining as usize);
            let count = file.read(&mut buffer[..count])?;
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Truncated multipart part",
                ));
            }
            self.hasher.update(&buffer[..count]);
            self.remaining -= count as u64;
            return Ok(count);
        }
    }
}
