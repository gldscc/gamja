use super::*;
mod clone;
mod copy;
fn digest_failure(state: &State, value: &mut Upload, raw: &[u8]) -> Result<Error> {
    value.phase = "active".into();
    let _ = state
        .records
        .apply(&[change(key(&value.id), Some(raw), Some(encoded(value)?))]);
    Ok(Error::new(
        400,
        "DIGEST_INVALID",
        "uploaded bytes do not match digest",
    ))
}
pub(crate) fn finish(
    state: &Arc<State>,
    repo: &str,
    id: &str,
    owner: &str,
    digest: &str,
) -> Result<Upload> {
    let (mut value, mut raw) = get(state, repo, id, owner)?;
    if value.phase == "complete" {
        if value.digest.as_deref() == Some(digest)
            && (state
                .objects
                .head_object(state.config.dataset, &wire::blob_key(repo, digest))
                .is_ok()
                || crate::cdc::head_blob(state, repo, digest)?.is_some())
        {
            return Ok(value);
        }
        return Err(Error::unknown());
    }
    if !matches!(value.phase.as_str(), "active" | "finalizing") {
        return Err(Error::unknown());
    }
    if value.phase == "active" {
        value.phase = "finalizing".into();
        state
            .records
            .apply(&[change(key(id), Some(&raw), Some(encoded(&value)?))])?;
        raw = encoded(&value)?.into();
    }
    if value.bytes >= state.config.cdc_dedup_min_bytes {
        let _repo = state.repositories[shard(repo)]
            .lock()
            .map_err(|_| Error::busy())?;
        let Some(published_bytes) = crate::cdc::publish_upload(state, &value, repo, digest)? else {
            return Err(digest_failure(state, &mut value, &raw)?);
        };
        if published_bytes != value.bytes {
            return Err(Error::new(500, "UNKNOWN", "published blob size mismatch"));
        }
        value.phase = "complete".into();
        value.digest = Some(digest.into());
        terminal(state, &value, &raw)?;
        drop(_repo);
        let _ = cleanup_parts(state, &mut value, 16);
        return Ok(value);
    }
    let source = match clone::verified_source(state, &value, digest) {
        Err(error) if error.code == "DIGEST_INVALID" => {
            return Err(digest_failure(state, &mut value, &raw)?);
        }
        result => result?,
    };
    let _repo = state.repositories[shard(repo)]
        .lock()
        .map_err(|_| Error::busy())?;
    let object = if let Some(source) = source {
        let capability = state.objects.cloning().ok_or_else(Error::busy)?;
        capability.clone_object(
            capability.domain_id(),
            &source,
            &wire::blob_key(repo, digest),
            ObjectCondition::Any,
            digest.as_bytes(),
        )?
    } else {
        match copy::publish(state, &value, repo, digest)? {
            Some(object) => object,
            None => return Err(digest_failure(state, &mut value, &raw)?),
        }
    };
    if object.size != value.bytes {
        return Err(Error::new(500, "UNKNOWN", "published blob size mismatch"));
    }
    value.phase = "complete".into();
    value.digest = Some(digest.into());
    terminal(state, &value, &raw)?;
    // Namespace and repository publication are durable. Private cleanup stays
    // under the upload guard, without holding up other repository operations.
    drop(_repo);
    let _ = cleanup_parts(state, &mut value, 16);
    Ok(value)
}
