use contracts::StateMutation;
use s3s::S3Result;

use super::{records::*, *};

pub(super) fn update(
    state: &crate::server::State,
    slots: i128,
    bytes: i128,
    extra: &[StateMutation],
) -> S3Result<()> {
    for _ in 0..RETRIES {
        let mut control = control(state)?;
        let next_slots = control.value.slots as i128 + slots;
        let next_bytes = control.value.bytes as i128 + bytes;
        if next_slots < 0 || next_bytes < 0 {
            return Err(s3s::s3_error!(
                InternalError,
                "Native multipart quota underflow"
            ));
        }
        if slots > 0 && next_slots > state.config.multipart.max_multipart_uploads as i128
            || bytes > 0 && next_bytes > state.config.limits.max_spool_bytes as i128
        {
            return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
        }
        control.value.slots = next_slots as u64;
        control.value.bytes = next_bytes as u64;
        let mut changes = Vec::with_capacity(extra.len() + 1);
        changes.push(replacement(
            "control".to_owned(),
            &control.bytes,
            Some(encode(&control.value)?),
        ));
        changes.extend_from_slice(extra);
        match apply(state, &changes) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => continue,
            Err(failure) => return Err(error(failure)),
        }
    }
    Err(s3s::s3_error!(
        OperationAborted,
        "Native multipart quota changed concurrently"
    ))
}

pub(super) fn available_creates(state: &crate::server::State) -> S3Result<usize> {
    let control = control(state)?;
    let avail_slots = state
        .config
        .multipart
        .max_multipart_uploads
        .saturating_sub(control.value.slots as usize);
    let avail_bytes = state
        .config
        .limits
        .max_spool_bytes
        .saturating_sub(control.value.bytes);
    let avail_by_bytes = usize::try_from(avail_bytes / SESSION_CHARGE).unwrap_or(usize::MAX);
    Ok(avail_slots.min(avail_by_bytes))
}

fn delete_data(
    state: &crate::server::State,
    dataset: u64,
    upload: &str,
    data: &str,
) -> S3Result<()> {
    crate::server::safe_id(upload)?;
    crate::server::safe_id(data)?;
    match state.config.multipart.persistent_state.parts.delete_object(
        model::DatasetId(dataset),
        &data_key(upload, data),
        model::ObjectCondition::Any,
    ) {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(failure) => Err(error(failure)),
    }
}

pub(super) fn recover_intent(state: &crate::server::State, key: &str) -> S3Result<bool> {
    let Some(intent) = load::<Intent>(state, key)? else {
        return Ok(false);
    };
    if key != intent_key(&intent.value.upload, &intent.value.id)
        || !(1..=10000).contains(&intent.value.part)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let upload_key = upload_key(&intent.value.upload);
    let mut upload = load::<Upload>(state, &upload_key)?
        .ok_or_else(|| s3s::s3_error!(InternalError, "Orphaned multipart intent"))?;
    if intent.value.dataset != upload.value.dataset
        || intent.value.new_charge < PART_CHARGE
        || intent
            .value
            .old_data
            .as_ref()
            .is_some_and(|old| old == &intent.value.new_data)
        || intent.value.old_data.is_none() && intent.value.old_charge != 0
        || intent.value.old_data.is_some() && intent.value.old_charge < PART_CHARGE
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart intent identity/charge"
        ));
    }
    let mut changes = vec![replacement(key.to_owned(), &intent.bytes, None)];
    let refund = if intent.value.published {
        if let Some(old) = &intent.value.old_data {
            if load::<PartRecord>(state, &part_key(&intent.value.upload, intent.value.part))?
                .is_some_and(|current| current.value.part.data == *old)
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Cleanup attempted to delete current part"
                ));
            }
            delete_data(state, intent.value.dataset, &intent.value.upload, old)?;
        }
        intent.value.old_charge
    } else {
        if load::<PartRecord>(state, &part_key(&intent.value.upload, intent.value.part))?
            .is_some_and(|part| part.value.part.data == intent.value.new_data)
        {
            return Err(s3s::s3_error!(
                InternalError,
                "Prepared intent is already visible"
            ));
        }
        delete_data(
            state,
            intent.value.dataset,
            &intent.value.upload,
            &intent.value.new_data,
        )?;
        if upload.value.inflight.as_deref() != Some(&intent.value.id) {
            return Err(s3s::s3_error!(
                InternalError,
                "Multipart intent ownership mismatch"
            ));
        }
        upload.value.inflight = None;
        upload.value.sequence = upload
            .value
            .sequence
            .checked_add(1)
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        changes.push(replacement(
            upload_key,
            &upload.bytes,
            Some(encode(&upload.value)?),
        ));
        intent.value.new_charge
    };
    update(state, 0, -(refund as i128), &changes)?;
    state.quota.release(refund);
    Ok(true)
}

pub(super) fn recover_inflight(
    state: &crate::server::State,
    upload: &Loaded<Upload>,
) -> S3Result<()> {
    if let Some(intent) = &upload.value.inflight {
        recover_intent(state, &intent_key(&upload.value.id, intent))?;
    }
    Ok(())
}

/// Returns true once all payloads and the replay/session record have been removed.
pub(super) fn reap_upload(
    state: &crate::server::State,
    id: &str,
    remaining: &mut usize,
) -> S3Result<bool> {
    let Some(upload) = load::<Upload>(state, &upload_key(id))? else {
        return Ok(true);
    };
    if !matches!(upload.value.phase, Phase::Aborting | Phase::Done) {
        return Ok(false);
    }
    let pending = state
        .config
        .multipart
        .persistent_state
        .records
        .list(&format!("q/{id}/"), None, 1)
        .map_err(error)?;
    if let Some(key) = pending.keys.first() {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        recover_intent(state, key)?;
        return Ok(false);
    }
    let prefix = format!("p/{id}/");
    let page = state
        .config
        .multipart
        .persistent_state
        .records
        .list(&prefix, None, (*remaining).clamp(1, 128))
        .map_err(error)?;
    for key in page.keys {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        let part = load::<PartRecord>(state, &key)?.ok_or_else(|| s3s::s3_error!(InternalError))?;
        if key != part_key(id, part.value.part.number) {
            return Err(s3s::s3_error!(InternalError));
        }
        if part.value.dataset != upload.value.dataset
            || part.value.part.version != 1
            || !(1..=10000).contains(&part.value.part.number)
            || part.value.part.bytes > state.config.limits.max_object_bytes
        {
            return Err(s3s::s3_error!(InternalError));
        }
        delete_data(state, part.value.dataset, id, &part.value.part.data)?;
        let refund = part
            .value
            .part
            .bytes
            .checked_add(PART_CHARGE)
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        update(
            state,
            0,
            -(refund as i128),
            &[replacement(key, &part.bytes, None)],
        )?;
        state.quota.release(refund);
    }
    if !state
        .config
        .multipart
        .persistent_state
        .records
        .list(&prefix, None, 1)
        .map_err(error)?
        .keys
        .is_empty()
    {
        return Ok(false);
    }
    // Completed replay remains until TTL; abort tombstones can be removed after payload cleanup.
    if matches!(upload.value.phase, Phase::Done) {
        apply(state, &[remove(format!("g/{id}"))]).map_err(error)?;
        return Ok(false);
    }
    update(
        state,
        -1,
        -(SESSION_CHARGE as i128),
        &[
            replacement(upload_key(id), &upload.bytes, None),
            remove(ttl_key(&upload.value)),
            remove(index_key(&upload.value)),
            remove(dataset_key(&upload.value)),
            remove(format!("g/{id}")),
        ],
    )?;
    state.quota.release(SESSION_CHARGE);
    Ok(true)
}
