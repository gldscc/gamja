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
    state.reserve_spool_quota(byte_len)?;
    let intent_changes = [change(intent_key.clone(), None, Some(intent_bytes.clone()))];
    if let Err(error) = storage::preflight(&intent_changes) {
        let _ = state.release_spool_quota(byte_len);
        return Err(error);
    }
    match state.records.apply(&intent_changes) {
        Ok(()) => {}
        Err(error @ model::Error::OutcomeUnknown(_)) => {
            if state.records.load(&intent_key)?.as_deref() != Some(&intent_bytes) {
                let _ = state.release_spool_quota(byte_len);
                return Err(error.into());
            }
        }
        Err(error) => {
            let _ = state.release_spool_quota(byte_len);
            return Err(error.into());
        }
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

fn advance_staged_object_checkpoint(
    state: &State,
    value: &Upload,
    obj: &StagedObject,
) -> Option<Sha256Checkpoint> {
    struct HashWrite(sha2::Sha256, u64);
    impl Write for HashWrite {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            self.1 = self.1.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let cp = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)?;
    let hasher = cp.to_hasher()?;
    let object = state
        .objects
        .head_object(state.config.dataset, &obj.object_key)
        .ok()?;
    let mut writer = HashWrite(hasher, 0);
    state
        .objects
        .get_range(&object, 0, object.size, &mut writer)
        .ok()?;
    if writer.1 != object.size {
        return None;
    }
    Some(Sha256Checkpoint::from_hasher(
        value.bytes.checked_add(object.size)?,
        &writer.0,
    ))
}

fn append_staged_object(
    state: &Arc<State>,
    req: &AppendStageReq<'_>,
    staged: &mut StagedBody,
    obj: StagedObject,
) -> Result<Upload> {
    let staged_bytes = staged.bytes;
    if let Err(err) = state.reserve_spool_quota(staged_bytes) {
        staged.restore_object(obj);
        return Err(err);
    }
    for _ in 0..8 {
        let (value, raw) = match get(state, req.repo, req.id, req.owner) {
            Ok(loaded) => loaded,
            Err(err) => {
                let _ = state.release_spool_quota(staged_bytes);
                staged.restore_object(obj);
                return Err(err);
            }
        };
        if value.phase != "active" {
            let _ = state.release_spool_quota(staged_bytes);
            staged.restore_object(obj);
            return Err(Error::unknown());
        }
        if let Err(err) = validate_append(
            &value,
            req.range,
            Some(staged_bytes),
            state.config.max_blob_bytes,
        ) {
            let _ = state.release_spool_quota(staged_bytes);
            staged.restore_object(obj);
            return Err(err);
        }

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
            .map(|(_, cp)| cp.clone())
            .or_else(|| advance_staged_object_checkpoint(state, &value, &obj));
        if req.finalizing {
            // The durable part, quota charge, and frozen offset become visible in the same CAS.
            next.phase = "finalizing".into();
        }
        let changes = match (encoded(&next), encoded(&part)) {
            (Ok(n), Ok(p)) => [
                change(key(req.id), Some(&raw), Some(n)),
                change(part_key(req.id, value.parts), None, Some(p)),
                change(obj.intent_key.clone(), Some(&obj.intent_bytes), None),
            ],
            (Err(e), _) | (_, Err(e)) => {
                let _ = state.release_spool_quota(staged_bytes);
                staged.restore_object(obj);
                return Err(e);
            }
        };
        if let Err(err) = storage::preflight(&changes) {
            let _ = state.release_spool_quota(staged_bytes);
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
                let _ = state.release_spool_quota(staged_bytes);
                return Err(error.into());
            }
            Err(error) => {
                let _ = state.release_spool_quota(staged_bytes);
                staged.restore_object(obj);
                return Err(error.into());
            }
        }
    }
    let _ = state.release_spool_quota(staged_bytes);
    staged.restore_object(obj);
    Err(Error::busy())
}
