use super::{Record, Tag, by_digest, fkey, mkey, revision, tkey};
use crate::{
    server::{Gateway, State},
    storage::{self, change, load},
    wire::{self, Error, Reply, Result},
};
use serde::{Deserialize, Serialize};

pub(super) struct DeleteManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
}

impl DeleteManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let repo = self.repo;
        let reference = self.reference;
        gateway
            .work(move |state| remove(&state, &repo, &reference, None))
            .await?;
        Ok(wire::empty(202))
    }
}

pub(crate) fn remove(
    state: &State,
    repo: &str,
    reference: &str,
    expected: Option<&str>,
) -> Result<()> {
    let _guard = state.lock_repository(repo)?;
    if wire::tag(reference) {
        return remove_tag(state, repo, reference, expected);
    }
    remove_digest(state, repo, reference, expected)
}

fn remove_tag(state: &State, repo: &str, tag_name: &str, expected: Option<&str>) -> Result<()> {
    let key = tkey(repo, tag_name);
    let (_, raw) = load::<Tag>(state, &key)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "tag unknown"))?;
    if expected.is_some_and(|e| e != revision(&raw)) {
        return Err(Error::new(412, "UNKNOWN", "tag changed"));
    }
    state.records.apply(&[change(key, Some(&raw), None)])?;
    Ok(())
}

fn remove_digest(state: &State, repo: &str, digest: &str, expected: Option<&str>) -> Result<()> {
    wire::digest(digest)?;
    let (record, raw) = load::<Record>(state, &mkey(repo, digest))?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown"))?;
    if expected.is_some_and(|e| e != revision(&raw)) {
        return Err(Error::new(412, "UNKNOWN", "manifest changed"));
    }
    let mut changes = vec![change(mkey(repo, digest), Some(&raw), None)];
    if let Some(subject) = &record.subject {
        changes.push(storage::any(fkey(repo, subject, digest), None));
    }
    state.records.apply(&changes)?;
    state.objects.delete_object(
        state.config.dataset,
        &record.key,
        model::ObjectCondition::Any,
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(super) struct Orphan {
    pub(super) repo: String,
    pub(super) digest: String,
    pub(super) key: String,
}

pub(crate) fn cleanup(state: &State, limit: usize) -> Result<()> {
    for entry in state.records.list("manifest-gc/", None, limit)?.keys {
        let expires = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid manifest cleanup index"))?;
        if expires > storage::now() {
            break;
        }
        cleanup_orphan(state, entry)?;
    }
    Ok(())
}

fn cleanup_orphan(state: &State, entry: String) -> Result<()> {
    let Some((orphan, raw)) = load::<Orphan>(state, &entry)? else {
        return Ok(());
    };
    let _guard = state.lock_repository(&orphan.repo)?;
    match by_digest(state, &orphan.repo, &orphan.digest) {
        Ok(_) => {}
        Err(error) if error.status == 404 => delete_orphan_object(state, &orphan.key)?,
        Err(error) => return Err(error),
    }
    state.records.apply(&[change(entry, Some(&raw), None)])?;
    Ok(())
}

fn delete_orphan_object(state: &State, object_key: &str) -> Result<()> {
    match state.objects.delete_object(
        state.config.dataset,
        object_key,
        model::ObjectCondition::Any,
    ) {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
