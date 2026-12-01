use super::*;
pub(crate) fn cleanup_intent(
    state: &State,
    intent_key: &str,
    intent: &Intent,
    raw: &[u8],
) -> Result<()> {
    match state
        .objects
        .delete_object(state.config.dataset, &intent.key, ObjectCondition::Any)
    {
        Ok(()) | Err(model::Error::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    if intent.bytes == 0 {
        match state
            .records
            .apply(&[change(intent_key.into(), Some(raw), None)])
        {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {
                if state.records.load(intent_key)?.is_none() {
                    return Ok(());
                }
                return Err(Error::busy());
            }
            Err(error @ model::Error::OutcomeUnknown(_)) => {
                if state.records.load(intent_key)?.is_none() {
                    return Ok(());
                }
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }
    }
    let _counter = state.counter.lock().map_err(|_| Error::busy())?;
    for _ in 0..8 {
        let (mut counter, old) = storage::counters(state)?;
        counter.bytes = counter
            .bytes
            .checked_sub(intent.bytes)
            .ok_or_else(|| Error::new(500, "UNKNOWN", "intent quota underflow"))?;
        let changes = [
            change("control".into(), Some(&old), Some(encoded(&counter)?)),
            change(intent_key.into(), Some(raw), None),
        ];
        match state.records.apply(&changes) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {
                if state.records.load(intent_key)?.is_none() {
                    return Ok(());
                }
                continue;
            }
            Err(error @ model::Error::OutcomeUnknown(_)) => {
                if state.records.load(intent_key)?.is_none() {
                    return Ok(());
                }
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::busy())
}

pub(super) fn terminal(state: &State, value: &Upload, raw: &[u8]) -> Result<()> {
    let _counter = state.counter.lock().map_err(|_| Error::busy())?;
    for _ in 0..8 {
        let (mut counters, counter) = storage::counters(state)?;
        counters.uploads = counters
            .uploads
            .checked_sub(1)
            .ok_or_else(|| Error::new(500, "UNKNOWN", "upload count underflow"))?;
        match state.records.apply(&[
            change(key(&value.id), Some(raw), Some(encoded(value)?)),
            change("control".into(), Some(&counter), Some(encoded(&counters)?)),
            storage::mark_repo(&value.repo),
            storage::any(
                format!("gc/{}", value.id),
                (value.cleanup < value.parts).then(|| vec![1]),
            ),
        ]) {
            Ok(()) => {
                return Ok(());
            }
            Err(model::Error::Conflict(_)) => {
                if storage::load::<Upload>(state, &key(&value.id))?
                    .is_some_and(|(stored, _)| stored.phase == value.phase)
                {
                    return Ok(());
                }
            }
            Err(error @ model::Error::OutcomeUnknown(_)) => {
                if storage::load::<Upload>(state, &key(&value.id))?
                    .is_some_and(|(stored, _)| stored.phase == value.phase)
                {
                    return Ok(());
                }
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::busy())
}
pub(crate) fn cancel(state: &Arc<State>, repo: &str, id: &str, owner: &str) -> Result<()> {
    let (mut value, raw) = get(state, repo, id, owner)?;
    if value.phase == "complete" {
        return Err(Error::unknown());
    }
    if value.phase != "canceled" {
        value.phase = "canceled".into();
        terminal(state, &value, &raw)?;
    }
    let _ = cleanup_parts(state, &mut value, 32);
    Ok(())
}
pub(super) fn cleanup_parts(state: &State, value: &mut Upload, limit: u32) -> Result<()> {
    if !matches!(value.phase.as_str(), "complete" | "canceled") {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "cleanup requested for active upload",
        ));
    }
    let complete_at_entry = value.cleanup == value.parts;
    for index in value.cleanup..value.parts.min(value.cleanup + limit) {
        if index < value.cleanup {
            continue;
        }
        let pkey = part_key(&value.id, index);
        let Some((part, part_raw)) = storage::load::<Part>(state, &pkey)? else {
            if let Some((stored, _)) = storage::load::<Upload>(state, &key(&value.id))?
                && stored.cleanup > index
            {
                *value = stored;
                continue;
            }
            return Err(Error::new(500, "UNKNOWN", "cleanup part record missing"));
        };
        match state
            .objects
            .delete_object(state.config.dataset, &part.key, ObjectCondition::Any)
        {
            Ok(()) | Err(model::Error::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let _counter = state.counter.lock().map_err(|_| Error::busy())?;
        let old = encoded(value)?;
        let mut next = value.clone();
        next.cleanup = index + 1;
        let mut done = false;
        for _ in 0..8 {
            let (mut counter, raw) = storage::counters(state)?;
            counter.bytes = counter
                .bytes
                .checked_sub(part.bytes)
                .ok_or_else(|| Error::new(500, "UNKNOWN", "cleanup quota underflow"))?;
            let last = next.cleanup == next.parts;
            let changes = [
                change("control".into(), Some(&raw), Some(encoded(&counter)?)),
                change(key(&value.id), Some(&old), Some(encoded(&next)?)),
                change(pkey.clone(), Some(&part_raw), None),
                storage::any(
                    if last {
                        format!("gc/{}", value.id)
                    } else {
                        String::new()
                    },
                    None,
                ),
            ];
            match state.records.apply(&changes[..if last { 4 } else { 3 }]) {
                Ok(()) => {
                    done = true;
                    break;
                }
                Err(model::Error::Conflict(_)) => {
                    if let Some((stored, _)) = storage::load::<Upload>(state, &key(&value.id))?
                        && stored.cleanup >= next.cleanup
                    {
                        next = stored;
                        done = true;
                        break;
                    }
                    continue;
                }
                Err(error @ model::Error::OutcomeUnknown(_)) => {
                    if let Some((stored, _)) = storage::load::<Upload>(state, &key(&value.id))?
                        && stored.cleanup >= next.cleanup
                    {
                        next = stored;
                        done = true;
                        break;
                    }
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !done {
            return Err(Error::busy());
        }
        *value = next;
    }
    // Old complete records can retain a marker from before the combined cleanup CAS.
    if complete_at_entry {
        let key = format!("gc/{}", value.id);
        if state.records.load(&key)?.is_some() {
            state.records.remove(&key)?;
        }
    }
    Ok(())
}
pub(crate) fn cleanup(state: &Arc<State>, limit: usize) -> Result<()> {
    for entry in state.records.list("intent/", None, limit)?.keys {
        let expiry = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid intent expiry"))?;
        if expiry > storage::now() {
            break;
        }
        if let Some((intent, raw)) = storage::load::<Intent>(state, &entry)? {
            let _guard = state.uploads[shard(&intent.id)]
                .lock()
                .map_err(|_| Error::busy())?;
            cleanup_intent(state, &entry, &intent, &raw)?;
        }
    }

    for entry in state.records.list("gc/", None, limit)?.keys {
        let id = entry.strip_prefix("gc/").ok_or_else(Error::unknown)?;
        let _guard = state.uploads[shard(id)].lock().map_err(|_| Error::busy())?;
        if let Some((mut value, _)) = storage::load::<Upload>(state, &key(id))? {
            cleanup_parts(state, &mut value, 32)?;
        } else {
            state.records.remove(&entry)?;
        }
    }
    let page = state.records.list("expiry/", None, limit)?;
    for entry in page.keys {
        let Some((_, tail)) = entry.split_once('/') else {
            continue;
        };
        let Some((expiry, id)) = tail.split_once('/') else {
            continue;
        };
        let expiry = expiry
            .parse::<u64>()
            .map_err(|_| Error::new(500, "UNKNOWN", "invalid upload expiry index"))?;
        if expiry > storage::now() {
            break;
        }
        let _guard = state.uploads[shard(id)].lock().map_err(|_| Error::busy())?;
        let Some((mut value, raw)) = storage::load::<Upload>(state, &key(id))? else {
            state.records.remove(&entry)?;
            continue;
        };
        if matches!(value.phase.as_str(), "active" | "finalizing") {
            value.phase = "canceled".into();
            terminal(state, &value, &raw)?;
        }
        cleanup_parts(state, &mut value, 32)?;
        if value.cleanup == value.parts {
            state
                .records
                .apply(&[storage::any(key(id), None), storage::any(entry, None)])?;
        }
    }
    Ok(())
}
