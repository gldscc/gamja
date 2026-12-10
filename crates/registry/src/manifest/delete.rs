use super::{by_digest, revision};
use crate::{
    server::{Gateway, State},
    storage,
    wire::{self, Error, Reply, Result},
};
use model::ChunkId;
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
    let _guard = state.lock_repository(repo);
    if wire::tag(reference) {
        return remove_tag(state, repo, reference, expected);
    }
    remove_digest(state, repo, reference, expected)
}

fn remove_tag(state: &State, repo: &str, tag_name: &str, expected: Option<&str>) -> Result<()> {
    let (_, rev) = storage::load_tag(state, repo, tag_name)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "tag unknown"))?;
    if expected.is_some_and(|e| e != revision(rev)) {
        return Err(Error::new(412, "UNKNOWN", "tag changed"));
    }
    storage::delete_tag_if_rev(state, repo, tag_name, rev)?;
    Ok(())
}

fn remove_digest(state: &State, repo: &str, digest: &str, expected: Option<&str>) -> Result<()> {
    wire::digest(digest)?;
    let (record, rev) = storage::load_manifest(state, repo, digest)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown"))?;
    if expected.is_some_and(|e| e != revision(rev)) {
        return Err(Error::new(412, "UNKNOWN", "manifest changed"));
    }
    storage::delete_manifest_tx(state, repo, digest, rev, record.subject.as_deref())?;
    state.objects.delete_object(
        state.config.dataset,
        &record.key,
        model::ObjectCondition::Any,
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Orphan {
    pub(crate) repo: String,
    pub(crate) digest: String,
    pub(crate) key: String,
}

pub(crate) fn cleanup(state: &State, limit: usize) -> Result<()> {
    for (entry, orphan, rev) in storage::list_manifest_gc::<Orphan>(state, limit)? {
        let expires = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid manifest cleanup index"))?;
        if expires > storage::now() {
            continue;
        }
        cleanup_orphan(state, entry, orphan, rev)?;
    }
    Ok(())
}

fn cleanup_orphan(state: &State, entry: String, orphan: Orphan, rev: ChunkId) -> Result<()> {
    let Some(_guard) = state.try_lock_repository(&orphan.repo) else {
        return Ok(());
    };
    match by_digest(state, &orphan.repo, &orphan.digest) {
        Ok(_) => {}
        Err(error) if error.status == 404 => delete_orphan_object(state, &orphan.key)?,
        Err(error) => return Err(error),
    }
    storage::delete_manifest_gc(state, &entry, rev)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_manifest_cleanup_skips_locked_repo_without_blocking_worker() {
        let state = crate::server::test_state();
        let entry = format!("manifest-gc/{:020}/orphan-1", 0u64);
        let orphan = Orphan {
            repo: "shared".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            key: "r/shared/manifests/orphan".into(),
        };
        storage::put_manifest_gc(&state, &entry, &storage::encoded(&orphan).unwrap()).unwrap();

        let guard = state.lock_repository("shared");
        cleanup(&state, 16).unwrap();
        assert_eq!(
            storage::list_manifest_gc::<Orphan>(&state, 16)
                .unwrap()
                .len(),
            1
        );

        drop(guard);
        cleanup(&state, 16).unwrap();
        assert!(
            storage::list_manifest_gc::<Orphan>(&state, 16)
                .unwrap()
                .is_empty()
        );
    }
}
