use super::*;
use model::ChunkId;

pub(crate) fn cleanup_intent(
    state: &State,
    intent_key: &str,
    intent: &Intent,
    intent_rev: ChunkId,
) -> Result<()> {
    match state
        .objects
        .delete_object(state.config.dataset, &intent.key, ObjectCondition::Any)
    {
        Ok(()) | Err(model::Error::NotFound) => {}
        Err(error) => return Err(error.into()),
    }
    match storage::delete_intent(state, intent_key, intent_rev) {
        Ok(()) => state.release_spool_quota(intent.bytes),
        Err(error) => {
            if storage::load_upload_kv::<Intent>(state, intent_key)?.is_none() {
                return Ok(());
            }
            if matches!(error.status, 409) {
                return Err(Error::busy());
            }
            Err(error)
        }
    }
}

pub(super) fn terminal(state: &State, value: &Upload, mut rev: ChunkId) -> Result<()> {
    let _counter = state.lock_counter();
    for _ in 0..8 {
        match storage::terminal_upload_tx(state, &key(&value.id), rev, value) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if let Some((stored, fresh_rev)) =
                    storage::load_upload_kv::<Upload>(state, &key(&value.id))?
                {
                    if stored.phase == value.phase {
                        return Ok(());
                    }
                    if matches!(error.status, 409) {
                        rev = fresh_rev;
                        continue;
                    }
                }
                return Err(error);
            }
        }
    }
    Err(Error::busy())
}

pub(crate) fn cancel(state: &Arc<State>, repo: &str, id: &str, owner: &str) -> Result<()> {
    let (mut value, rev) = get(state, repo, id, owner)?;
    if value.phase == "complete" {
        return Err(Error::unknown());
    }
    if value.phase != "canceled" {
        value.phase = "canceled".into();
        terminal(state, &value, rev)?;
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
        let Some((part, part_rev)) = storage::load_upload_kv::<Part>(state, &pkey)? else {
            if let Some((stored, _)) = storage::load_upload_kv::<Upload>(state, &key(&value.id))?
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
        let mut cur = value.clone();
        let mut cur_rev = storage::load_upload_kv::<Upload>(state, &key(&value.id))?
            .map(|(_, r)| r)
            .unwrap_or_else(|| ChunkId::from_bytes(&encoded(&cur).unwrap_or_default()));
        let mut next = cur.clone();
        next.cleanup = index + 1;
        let mut done = false;
        let mut released_here = false;
        for _ in 0..8 {
            let last = next.cleanup == next.parts;
            match storage::cleanup_part_tx(
                state,
                &key(&value.id),
                cur_rev,
                &next,
                &pkey,
                part_rev,
                last,
            ) {
                Ok(()) => {
                    done = true;
                    released_here = true;
                    break;
                }
                Err(error) => {
                    if let Some((stored, fresh_rev)) =
                        storage::load_upload_kv::<Upload>(state, &key(&value.id))?
                    {
                        if stored.cleanup >= next.cleanup {
                            next = stored;
                            done = true;
                            if !matches!(error.status, 409) {
                                released_here = true;
                            }
                            break;
                        }
                        if matches!(error.status, 409) {
                            cur = stored;
                            cur_rev = fresh_rev;
                            next = cur.clone();
                            next.cleanup = index + 1;
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
        if !done {
            return Err(Error::busy());
        }
        if released_here {
            state.release_spool_quota(part.bytes)?;
        }
        *value = next;
    }
    if complete_at_entry {
        let gc_key = format!("gc/{}", value.id);
        let _ = storage::clear_gc_marker(state, &gc_key);
    }
    Ok(())
}

pub(crate) fn cleanup(state: &Arc<State>, limit: usize) -> Result<()> {
    for entry in storage::list_uploads_prefix(state, "intent/", limit)? {
        let expiry = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid intent expiry"))?;
        if expiry > storage::now() {
            continue;
        }
        if let Some((intent, rev)) = storage::load_upload_kv::<Intent>(state, &entry)? {
            let _guard = state.lock_upload(&intent.id);
            cleanup_intent(state, &entry, &intent, rev)?;
        }
    }

    for entry in storage::list_uploads_prefix(state, "gc/", limit)? {
        let id = entry.strip_prefix("gc/").ok_or_else(Error::unknown)?;
        let _guard = state.lock_upload(id);
        if let Some((mut value, _)) = storage::load_upload_kv::<Upload>(state, &key(id))? {
            cleanup_parts(state, &mut value, 32)?;
        } else {
            storage::clear_gc_marker(state, &entry)?;
        }
    }
    state.flush_spool_lease()?;
    for entry in storage::list_uploads_prefix(state, "expiry/", limit)? {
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
            continue;
        }
        let _guard = state.lock_upload(id);
        let Some((mut value, rev)) = storage::load_upload_kv::<Upload>(state, &key(id))? else {
            storage::clear_gc_marker(state, &entry)?;
            continue;
        };
        if matches!(value.phase.as_str(), "active" | "finalizing") {
            value.phase = "canceled".into();
            terminal(state, &value, rev)?;
        }
        cleanup_parts(state, &mut value, 32)?;
        if value.cleanup == value.parts {
            storage::remove_upload_expired(state, &key(id), &entry)?;
        }
    }
    state.flush_spool_lease()?;
    Ok(())
}
