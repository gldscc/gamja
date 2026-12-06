use super::*;
use sha2::Digest;

pub(crate) fn append(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    staged: &mut StagedBody,
    range: Option<&str>,
    finalizing: bool,
) -> Result<Upload> {
    let (value, raw) = get(state, repo, id, owner)?;
    if value.phase != "active" {
        return Err(Error::unknown());
    }
    validate_append(
        &value,
        range,
        Some(staged.bytes),
        state.config.max_blob_bytes,
    )?;
    if staged.bytes == 0 {
        return Ok(value);
    }
    match staged.take_payload() {
        StagedPayload::Empty => Ok(value),
        StagedPayload::Inline(bytes) => append_inline(state, id, value, &raw, &bytes, finalizing),
        StagedPayload::Object(obj) => append_staged_object(
            state,
            &AppendStageReq {
                repo,
                id,
                owner,
                range,
                finalizing,
            },
            staged,
            obj,
        ),
        StagedPayload::Committed => Err(Error::new(
            500,
            "UNKNOWN",
            "staged upload body already consumed",
        )),
    }
}

fn append_inline(
    state: &Arc<State>,
    id: &str,
    value: Upload,
    raw: &[u8],
    bytes: &[u8],
    finalizing: bool,
) -> Result<Upload> {
    let byte_len = bytes.len() as u64;
    let nonce = wire::id()?;
    let object_key = format!("upload-data/{id}/{:08}-{nonce}", value.parts);
    let intent = Intent {
        key: object_key.clone(),
        bytes: byte_len,
        id: id.into(),
    };
    let intent_key = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let intent_bytes = encoded(&intent)?;
    let mut next = value.clone();
    next.bytes += byte_len;
    next.parts += 1;
    next.sha256_state = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)
        .and_then(|cp| cp.advance(bytes));
    if finalizing {
        // The durable part and frozen offset become visible in the same CAS.
        next.phase = "finalizing".into();
    }
    let next_bytes = encoded(&next)?;
    let mut reserved = false;
    {
        let _counter = state.lock_counter();
        for _ in 0..8 {
            let (mut counters, counter) = storage::counters(state)?;
            counters.bytes = counters
                .bytes
                .checked_add(byte_len)
                .filter(|total| *total <= state.config.max_spool_bytes)
                .ok_or_else(Error::busy)?;
            let changes = [
                change("control".into(), Some(&counter), Some(encoded(&counters)?)),
                change(intent_key.clone(), None, Some(intent_bytes.clone())),
            ];
            storage::preflight(&changes)?;
            match state.records.apply(&changes) {
                Ok(()) => {
                    reserved = true;
                    break;
                }
                Err(model::Error::Conflict(_)) => continue,
                Err(error @ model::Error::OutcomeUnknown(_)) => {
                    if state.records.load(&intent_key)?.as_deref() == Some(&intent_bytes) {
                        reserved = true;
                        break;
                    }
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    if !reserved {
        return Err(Error::busy());
    }
    let uploaded = match state.objects.put_object_bytes(
        state.config.dataset,
        &object_key,
        bytes,
        ObjectCondition::Missing,
        &[],
    ) {
        Ok(info) => info,
        Err(error) => {
            if !matches!(error, model::Error::OutcomeUnknown(_)) {
                let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
            }
            return Err(error.into());
        }
    };
    if uploaded.size != byte_len {
        let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
        return Err(Error::new(500, "UNKNOWN", "uploaded part size mismatch"));
    }
    let part = Part {
        key: object_key.clone(),
        bytes: byte_len,
        sha256: format!(
            "sha256:{}",
            model::hex::encode(&sha2::Sha256::digest(bytes))
        ),
        object_version: model::hex::encode(&uploaded.version.0),
    };
    let part_bytes = match encoded(&part) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
            return Err(error);
        }
    };
    let changes = [
        change(key(id), Some(raw), Some(next_bytes)),
        change(part_key(id, value.parts), None, Some(part_bytes)),
        change(intent_key.clone(), Some(&intent_bytes), None),
    ];
    if let Err(error) = storage::preflight(&changes) {
        let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
        return Err(error);
    }
    match state.records.apply(&changes) {
        Ok(()) => Ok(next),
        Err(error @ model::Error::OutcomeUnknown(_)) => {
            if storage::load::<Part>(state, &part_key(id, value.parts))?
                .is_some_and(|(stored, _)| stored.key == object_key)
            {
                Ok(next)
            } else {
                Err(error.into())
            }
        }
        Err(error) => {
            let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
            Err(error.into())
        }
    }
}

struct AppendStageReq<'a> {
    repo: &'a str,
    id: &'a str,
    owner: &'a str,
    range: Option<&'a str>,
    finalizing: bool,
}

fn append_staged_object(
    state: &Arc<State>,
    req: &AppendStageReq<'_>,
    staged: &mut StagedBody,
    obj: StagedObject,
) -> Result<Upload> {
    let staged_bytes = staged.bytes;
    let _counter = state.lock_counter();
    for _ in 0..8 {
        let (value, raw) = match get(state, req.repo, req.id, req.owner) {
            Ok(loaded) => loaded,
            Err(err) => {
                staged.restore_object(obj);
                return Err(err);
            }
        };
        if value.phase != "active" {
            staged.restore_object(obj);
            return Err(Error::unknown());
        }
        if let Err(err) = validate_append(
            &value,
            req.range,
            Some(staged_bytes),
            state.config.max_blob_bytes,
        ) {
            staged.restore_object(obj);
            return Err(err);
        }
        let (mut counters, counter_raw) = match storage::counters(state) {
            Ok(loaded) => loaded,
            Err(err) => {
                staged.restore_object(obj);
                return Err(err);
            }
        };
        let Some(next_total_bytes) = counters
            .bytes
            .checked_add(staged_bytes)
            .filter(|total| *total <= state.config.max_spool_bytes)
        else {
            staged.restore_object(obj);
            return Err(Error::busy());
        };
        counters.bytes = next_total_bytes;

        let part = Part {
            key: obj.object_key.clone(),
            bytes: staged_bytes,
            sha256: obj.sha256.clone(),
            object_version: obj.object_version.clone(),
        };
        let mut next = value.clone();
        next.bytes += staged_bytes;
        next.parts += 1;
        next.sha256_state = obj
            .cumulative_sha256
            .as_ref()
            .filter(|(before, _)| *before == value.bytes)
            .map(|(_, cp)| cp.clone());
        if req.finalizing {
            // The durable part, quota charge, and frozen offset become visible in the same CAS.
            next.phase = "finalizing".into();
        }
        let changes = match (encoded(&counters), encoded(&next), encoded(&part)) {
            (Ok(c), Ok(n), Ok(p)) => [
                change("control".into(), Some(&counter_raw), Some(c)),
                change(key(req.id), Some(&raw), Some(n)),
                change(part_key(req.id, value.parts), None, Some(p)),
                change(obj.intent_key.clone(), Some(&obj.intent_bytes), None),
            ],
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                staged.restore_object(obj);
                return Err(e);
            }
        };
        if let Err(err) = storage::preflight(&changes) {
            staged.restore_object(obj);
            return Err(err);
        }
        match state.records.apply(&changes) {
            Ok(()) => return Ok(next),
            Err(model::Error::Conflict(_)) => continue,
            Err(error @ model::Error::OutcomeUnknown(_)) => {
                // Keep `staged` consumed so uncommitted cleanup does not delete a live object.
                if storage::load::<Part>(state, &part_key(req.id, value.parts))?
                    .is_some_and(|(stored, _)| stored.key == obj.object_key)
                {
                    return Ok(next);
                }
                return Err(error.into());
            }
            Err(error) => {
                staged.restore_object(obj);
                return Err(error.into());
            }
        }
    }
    staged.restore_object(obj);
    Err(Error::busy())
}
