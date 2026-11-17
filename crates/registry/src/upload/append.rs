use super::*;
pub(crate) fn append(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    spool: &mut Spool,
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
        Some(spool.bytes),
        state.config.max_blob_bytes,
    )?;
    if spool.bytes == 0 {
        return Ok(value);
    }
    let nonce = wire::id()?;
    let object_key = format!("upload-data/{id}/{:08}-{nonce}", value.parts);
    let intent = Intent {
        key: object_key.clone(),
        bytes: spool.bytes,
        id: id.into(),
    };
    let intent_key = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let intent_bytes = encoded(&intent)?;
    let part = Part {
        key: object_key.clone(),
        bytes: spool.bytes,
    };
    let mut next = value.clone();
    next.bytes += spool.bytes;
    next.parts += 1;
    if finalizing {
        // The durable part and frozen offset become visible in the same CAS.
        next.phase = "finalizing".into();
    }
    let next_bytes = encoded(&next)?;
    let part_bytes = encoded(&part)?;
    let mut reserved = false;
    {
        let _counter = state.counter.lock().map_err(|_| Error::busy())?;
        for _ in 0..8 {
            let (mut counters, counter) = storage::counters(state)?;
            counters.bytes = counters
                .bytes
                .checked_add(spool.bytes)
                .filter(|bytes| *bytes <= state.config.max_spool_bytes)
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
                    spool.transfer();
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
    // The durable intent owns the quota before any object namespace can be published.
    spool.transfer();
    let changes = [
        change(key(id), Some(&raw), Some(next_bytes)),
        change(part_key(id, value.parts), None, Some(part_bytes)),
        change(intent_key.clone(), Some(&intent_bytes), None),
    ];
    storage::preflight(&changes)?;
    let mut input = spool.reader()?;
    if let Err(error) = state.objects.put_object(
        state.config.dataset,
        &object_key,
        &mut input,
        ObjectCondition::Missing,
        &[],
    ) {
        if !matches!(error, model::Error::OutcomeUnknown(_)) {
            let _ = cleanup_intent(state, &intent_key, &intent, &intent_bytes);
        }
        return Err(error.into());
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
