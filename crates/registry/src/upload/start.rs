use super::*;
pub(crate) fn get(
    state: &State,
    repo: &str,
    id: &str,
    owner: &str,
) -> Result<(Upload, contracts::StateValue)> {
    if !wire::valid_id(id) {
        return Err(Error::unknown());
    }
    let (value, raw) = storage::load::<Upload>(state, &key(id))?.ok_or_else(Error::unknown)?;
    if value.repo != repo
        || value.owner != owner
        || value.id != id
        || value.parts > 4096
        || value.bytes > state.config.max_blob_bytes
        || value.expires < storage::now()
    {
        return Err(Error::unknown());
    }
    Ok((value, raw))
}
pub(crate) fn create(state: &State, repo: &str, owner: &str) -> Result<Upload> {
    let _counter = state.lock_counter();
    for _ in 0..8 {
        let (mut counters, raw) = storage::counters(state)?;
        if counters.uploads >= state.config.max_uploads {
            return Err(Error::busy());
        }
        let id = wire::id()?;
        let value = Upload {
            id: id.clone(),
            repo: repo.into(),
            owner: owner.into(),
            bytes: 0,
            parts: 0,
            phase: "active".into(),
            expires: storage::now() + state.config.upload_ttl.as_secs(),
            digest: None,
            cleanup: 0,
            sha256_state: Some(Sha256Checkpoint::new()),
        };
        counters.uploads += 1;
        let changes = [
            change("control".into(), Some(&raw), Some(encoded(&counters)?)),
            change(key(&id), None, Some(encoded(&value)?)),
            storage::mark_repo(repo),
            change(
                format!("expiry/{:020}/{id}", value.expires),
                None,
                Some(vec![1]),
            ),
        ];
        match state.records.apply(&changes) {
            Ok(()) => return Ok(value),
            Err(model::Error::Conflict(_)) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::busy())
}
