use std::collections::BTreeMap;

use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{upload_part_output, validate_staged_part, validate_upload_part_request};
use super::{records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::now,
    server::{StagedBody, State, random_id},
};

pub(super) struct PartCommit {
    pub(super) id: String,
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) principal: String,
    pub(super) part_number: i32,
    pub(super) bytes: u64,
    pub(super) etag: String,
    pub(super) checksums: BTreeMap<String, String>,
    pub(super) staged: StagedBody,
}

pub(crate) async fn upload(
    gateway: &Gateway,
    req: S3Request<UploadPartInput>,
) -> S3Result<S3Response<UploadPartOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    validate_upload_part_request(&req)?;
    recover_before_stage(
        gateway,
        &req.input.upload_id,
        &req.input.bucket,
        &req.input.key,
        &principal,
    )
    .await?;
    let staged = gateway
        .receive_part(req.input.body, &req.headers, req.input.content_length)
        .await?;
    let (etag, checksums) = validate_staged_part(
        &staged,
        req.input.content_length,
        &req.headers,
        req.trailing_headers,
    )?;
    let bytes = staged.bytes;
    let output = checksums.clone();
    let response_etag = etag.clone();
    let id = req.input.upload_id;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let commit = PartCommit {
        id,
        bucket: req.input.bucket,
        key: req.input.key,
        principal,
        part_number: req.input.part_number,
        bytes,
        etag,
        checksums,
        staged,
    };
    gateway
        .blocking(move || {
            let _lock = lock;
            commit_part_blocking(&state, commit)
        })
        .await?;
    Ok(upload_part_output(response_etag, &output))
}

/// Recover a prior unacknowledged reservation before accepting another potentially large body.
pub(super) async fn recover_before_stage(
    gateway: &Gateway,
    upload_id: &str,
    bucket: &str,
    key: &str,
    principal: &str,
) -> S3Result<()> {
    let prelock = gateway.state.lock_upload(upload_id).await;
    let state = gateway.state.clone();
    let pre = (
        upload_id.to_owned(),
        bucket.to_owned(),
        key.to_owned(),
        principal.to_owned(),
    );
    gateway
        .blocking(move || {
            let _lock = prelock;
            let upload = load_upload(&state, &pre.0, &pre.1, &pre.2, &pre.3)?;
            if upload
                .value
                .web
                .as_ref()
                .is_some_and(|w| w.completion.is_some())
                || !matches!(upload.value.phase, Phase::Open)
            {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            with_upload_branch(upload.value.session.branch.as_ref(), || {
                quota::recover_inflight(&state, &upload)?;
                Ok(())
            })
        })
        .await
}

pub(super) fn commit_part_blocking(state: &State, mut commit: PartCommit) -> S3Result<()> {
    let mut upload = load_upload(
        state,
        &commit.id,
        &commit.bucket,
        &commit.key,
        &commit.principal,
    )?;
    if !matches!(upload.value.phase, Phase::Open) || upload.value.inflight.is_some() {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let snapshot_branch = upload.value.session.branch.clone();
    let scope =
        snapshot_branch.map(|branch| std::sync::Arc::new(branch) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(scope, move || {
        let previous = load_part(state, &upload.value, commit.part_number)?;
        if previous.as_ref().is_some_and(|old| {
            old.value.part.bytes == commit.bytes
                && old.value.part.etag == commit.etag
                && old.value.part.checksums.get("sha256") == commit.checksums.get("sha256")
        }) {
            return Ok(());
        }
        let dataset = upload.value.dataset;
        let (intent_id, data) = reserve_part_intent(
            state,
            &mut upload,
            commit.part_number,
            commit.bytes,
            &previous,
        )?;
        // Once durable reservation exists, Drop must not refund a possibly committed private body.
        commit.staged.handoff();
        write_part_payload(
            state,
            dataset,
            &commit.id,
            &data,
            commit.bytes,
            &mut commit.staged,
        )?;
        finalize_part_commit(state, dataset, &intent_id, data, &previous, commit)
    })
}

fn reserve_part_intent(
    state: &State,
    upload: &mut Loaded<Upload>,
    part_number: i32,
    bytes: u64,
    previous: &Option<Loaded<PartRecord>>,
) -> S3Result<(String, String)> {
    let id = &upload.value.id;
    let intent_id = random_id()?;
    let data = random_id()?;
    let charge = bytes
        .checked_add(PART_CHARGE)
        .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
    let intent = Intent {
        id: intent_id.clone(),
        upload: id.clone(),
        part: part_number,
        dataset: upload.value.dataset,
        new_data: data.clone(),
        new_charge: charge,
        old_data: previous.as_ref().map(|old| old.value.part.data.clone()),
        old_charge: previous
            .as_ref()
            .map(|old| old.value.part.bytes + PART_CHARGE)
            .unwrap_or(0),
        published: false,
    };
    upload.value.inflight = Some(intent_id.clone());
    upload.value.sequence = upload
        .value
        .sequence
        .checked_add(1)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    state.quota.reserve(PART_CHARGE)?;
    let reserved = [
        replacement(upload_key(id), &upload.bytes, Some(encode(&upload.value)?)),
        missing(intent_key(id, &intent_id), encode(&intent)?),
    ];
    if let Err(failure) = quota::update(state, 0, charge as i128, &reserved) {
        state.quota.release(PART_CHARGE);
        return Err(failure);
    }
    Ok((intent_id, data))
}

fn write_part_payload(
    state: &State,
    dataset: u64,
    upload_id: &str,
    data: &str,
    bytes: u64,
    staged: &mut StagedBody,
) -> S3Result<()> {
    let key = data_key(upload_id, data);
    let payload = if let Some(buffer) = staged.take_buffered() {
        state
            .config
            .multipart
            .persistent_state
            .parts
            .put_object_bytes(
                model::DatasetId(dataset),
                &key,
                buffer.as_slice(),
                model::ObjectCondition::Missing,
                &[],
            )
            .map_err(error)?
    } else {
        let mut input = staged.reader()?;
        state
            .config
            .multipart
            .persistent_state
            .parts
            .put_object(
                model::DatasetId(dataset),
                &key,
                &mut input,
                model::ObjectCondition::Missing,
                &[],
            )
            .map_err(error)?
    };
    if payload.size != bytes {
        return Err(s3s::s3_error!(
            InternalError,
            "Private part length mismatch"
        ));
    }
    Ok(())
}

fn finalize_part_commit(
    state: &State,
    dataset: u64,
    intent_id: &str,
    data: String,
    previous: &Option<Loaded<PartRecord>>,
    commit: PartCommit,
) -> S3Result<()> {
    let mut reserved_upload = load::<Upload>(state, &upload_key(&commit.id))?
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    if reserved_upload.value.inflight.as_deref() != Some(intent_id)
        || !matches!(reserved_upload.value.phase, Phase::Open)
    {
        return Err(s3s::s3_error!(OperationAborted));
    }
    let persisted_intent = load::<Intent>(state, &intent_key(&commit.id, intent_id))?
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let mut intent = persisted_intent.value;
    intent.published = true;
    let record = PartRecord {
        dataset,
        part: StoredPart {
            version: 1,
            number: commit.part_number,
            data,
            bytes: commit.bytes,
            etag: commit.etag,
            modified: now(),
            checksums: commit.checksums,
        },
    };
    let key = part_key(&commit.id, commit.part_number);
    let part_change = match previous {
        Some(old) => replacement(key, &old.bytes, Some(encode(&record)?)),
        None => missing(key, encode(&record)?),
    };
    reserved_upload.value.inflight = None;
    reserved_upload.value.session.touched = now();
    save_upload(
        state,
        &mut reserved_upload,
        &[
            part_change,
            replacement(
                intent_key(&commit.id, intent_id),
                &persisted_intent.bytes,
                Some(encode(&intent)?),
            ),
        ],
    )?;
    let _ = quota::recover_intent(state, &intent_key(&commit.id, intent_id));
    Ok(())
}
