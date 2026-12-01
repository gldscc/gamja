use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use md5::{Digest, Md5};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};

use super::{
    common::{
        CompositeEtag, RequestChecksums, complete_output, extract_completed_parts,
        needs_full_checksums, spool_completion_signature,
    },
    part::{StoredPart, data_path, part_path},
    session::{Session, load_session, stripe},
};
use crate::{
    Gateway,
    authentication::authorize,
    object::{full_checksums, now, publish_object, reject_unsupported_headers},
    server::{
        State,
        spool::{internal, load_json, safe_id, sync_dir},
    },
};

type PartSource = (PathBuf, u64, String);

#[derive(Serialize, Deserialize)]
pub(super) struct Completion {
    pub(super) signature: String,
    pub(super) etag: String,
    pub(super) generation: u64,
}

struct CompleteContext {
    dataset: model::DatasetId,
    id: String,
    bucket: String,
    key: String,
    principal: String,
    parts: Vec<CompletedPart>,
    request_checksums: RequestChecksums,
    mpu_object_size: Option<i64>,
    expected: model::ObjectCondition,
}

pub(crate) async fn complete(
    gateway: &Gateway,
    mut req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    if gateway.state.config.persistent_state.is_some() {
        return super::native::complete(gateway, req).await;
    }
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = extract_completed_parts(req.input.multipart_upload.take())?;
    let request_checksums = RequestChecksums::take_from_complete(&mut req.input);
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
    let ctx = CompleteContext {
        dataset,
        id,
        bucket,
        key,
        principal,
        parts,
        request_checksums,
        mpu_object_size: req.input.mpu_object_size,
        expected,
    };
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            complete_blocking(&state, ctx)
        })
        .await?;
    Ok(complete_output(
        response_bucket,
        response_key,
        etag,
        &checksums,
    ))
}

fn complete_blocking(
    state: &State,
    ctx: CompleteContext,
) -> S3Result<(String, HashMap<String, String>)> {
    let (dir, mut session) = load_session(state, &ctx.id, &ctx.bucket, &ctx.key, &ctx.principal)?;
    let signature = spool_completion_signature(&ctx.parts, &ctx.request_checksums)?;
    if let Some(completed) = session.completed {
        if completed.signature != signature {
            return Err(s3s::s3_error!(InvalidPart));
        }
        return Ok((completed.etag, session.metadata.checksums));
    }
    let (sources, etag) = collect_part_sources(
        &dir,
        &ctx.parts,
        state.config.max_object_bytes,
        ctx.mpu_object_size,
    )?;
    verify_full_checksums(&mut session, &sources, &ctx.request_checksums)?;
    publish_and_finalize(
        state,
        &dir,
        &mut session,
        &ctx,
        sources,
        etag.clone(),
        signature,
    )?;
    Ok((etag, session.metadata.checksums))
}

fn collect_part_sources(
    dir: &Path,
    parts: &[CompletedPart],
    max_object_bytes: u64,
    mpu_object_size: Option<i64>,
) -> S3Result<(Vec<PartSource>, String)> {
    let mut sources = Vec::with_capacity(parts.len());
    let mut composite = CompositeEtag::new(max_object_bytes);
    for (index, part) in parts.iter().enumerate() {
        let number = part
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let stored: StoredPart =
            load_json(&part_path(dir, number)).map_err(|_| s3s::s3_error!(InvalidPart))?;
        composite.validate_and_push(part, &stored, number, index + 1 == parts.len())?;
        sources.push((data_path(dir, &stored)?, stored.bytes, stored.etag));
    }
    let etag = composite.finish(mpu_object_size)?;
    Ok((sources, etag))
}

fn verify_full_checksums(
    session: &mut Session,
    sources: &[PartSource],
    request_checksums: &RequestChecksums,
) -> S3Result<()> {
    if !needs_full_checksums(session.checksum_algorithm.as_deref(), request_checksums) {
        return Ok(());
    }
    session.metadata.checksums = full_checksums(&mut PartsReader::new(sources.to_vec()))?;
    request_checksums.verify_full(&session.metadata.checksums)
}

fn publish_and_finalize(
    state: &State,
    dir: &Path,
    session: &mut Session,
    ctx: &CompleteContext,
    sources: Vec<PartSource>,
    etag: String,
    signature: String,
) -> S3Result<()> {
    let mut reader = PartsReader::new(sources);
    session.metadata.etag = etag.clone();
    session.metadata.modified = now();
    let object = publish_object(
        state,
        ctx.dataset,
        &ctx.key,
        &mut reader,
        &mut session.metadata,
        ctx.expected,
    )?;
    session.completed = Some(Completion {
        signature,
        etag,
        generation: object.generation,
    });
    session.touched = now();
    state.quota.save_json(&dir.join("state.json"), session)?;
    for entry in fs::read_dir(dir).map_err(internal)? {
        let entry = entry.map_err(internal)?;
        if entry.file_name() != "state.json" {
            state.quota.remove(&entry.path())?;
        }
    }
    sync_dir(dir)
}

struct PartsReader {
    parts: std::vec::IntoIter<PartSource>,
    current: Option<fs::File>,
    remaining: u64,
    hasher: Md5,
    etag: String,
}

impl PartsReader {
    fn new(parts: Vec<PartSource>) -> Self {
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
