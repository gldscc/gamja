//! Delegate collection publication as one native transaction, not a delete-then-copy sequence.
use super::*;
impl Files {
    pub(super) fn deferred_destination(&self, p: &str) -> bool {
        self.0.destination.as_ref().is_some_and(|(target, n)| {
            n.is_some()
                && (p == target
                    || (n.as_ref().is_some_and(|n| n.kind == "directory")
                        && p.starts_with(&format!("{target}/"))))
        })
    }
    pub(super) async fn copy_collection(&self, to: String) -> FsResult<()> {
        let source = self.0.source.clone();
        let node = self.0.source_node.clone().ok_or(FsError::NotFound)?;
        self.require(&source, "get")?;
        self.require(&to, "put")?;
        let epoch = self.0.collection_epoch.ok_or(FsError::GeneralFailure)?;
        let scope = self.0.clone();
        let target = scope
            .destination
            .as_ref()
            .and_then(|(_, n)| n.as_ref())
            .map(|n| n.version.clone());
        let permit = scope
            .state
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| FsError::InsufficientStorage)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("dav-collection".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let _permit = permit;
                let result = match scope.state.files.as_collection() {
                    Some(collections) => collections.copy_collection(
                        auth::user::storage::Collection {
                            share: &scope.share,
                            source: &source,
                            source_version: &node.version,
                            target: &to,
                            target_version: target.as_deref(),
                            epoch,
                            recursive: scope.recursive,
                        },
                        &scope.cancel,
                    ),
                    None => Err(model::Error::InvalidArgument(
                        "collection transactions unsupported",
                    )),
                };
                if result.is_ok() {
                    scope.collection_done.store(true, Ordering::Release);
                }
                let _ = tx.send(result);
            })
            .map_err(|_| FsError::GeneralFailure)?;
        rx.await
            .map_err(|_| FsError::GeneralFailure)?
            .map(|_| ())
            .map_err(|e| error(&self.0, e))
    }
}
