use crate::{
    format::{self, corrupt},
    recovery::{self, Generation},
    service::BlobStore,
};
use model::{Error, Result};
use std::{fs, sync::Arc};
pub(super) fn publish(store: &BlobStore, old: &Generation, new: &Arc<Generation>) -> Result<()> {
    // Data/index files were individually synced before publication; every new directory is durable.
    format::sync_directory(&new.root.join("index"))?;
    format::sync_directory(&new.packs)?;
    format::sync_directory(&new.root)?;
    if let Err(error) = recovery::publish(&store.root, new.id) {
        // The rename may have reached disk even when directory sync failed. Never keep
        // accepting writes into the old generation after an uncertain root publication.
        store.publication_failed();
        return Err(error);
    }
    *store
        .data
        .write()
        .map_err(|_| corrupt("generation lock poisoned"))? = new.clone();
    fs::remove_dir_all(&old.root).map_err(|e| {
        Error::OutcomeUnknown(format!(
            "GC committed but old generation cleanup failed: {e}"
        ))
    })?;
    format::sync_directory(&store.root.join("data"))?;
    Ok(())
}
