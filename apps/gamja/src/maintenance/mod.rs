mod roots;
use crate::{backend::nfs::PersistentFiles, store};
use model::{Error, Result};
use std::{path::Path, sync::Arc};
use storage::config::Config;

pub fn stats(root: &Path, config: &Config) -> Result<()> {
    let services = store::open_services(root, config)?;
    println!("{:#?}", services.blob.stats()?);
    Ok(())
}

pub fn collect(root: &Path, config: &Config) -> Result<()> {
    // Opening every owner excludes a running daemon. No concurrent root mutation is allowed.
    let services = store::open_services(root, config)?;
    let filesystem = if root.join("filesystem.redb").exists() {
        let dataset =
            PersistentFiles::stored_dataset(root.join("filesystem.redb"), 2 * 1024 * 1024)
                .map_err(|e| Error::Backend(Box::new(e)))?;
        Some(Arc::new(
            PersistentFiles::open(
                root.join("filesystem.redb"),
                dataset,
                services.metadata.clone(),
                services.blob.clone(),
                2 * 1024 * 1024,
            )
            .map_err(|e| Error::Backend(Box::new(e)))?,
        ))
    } else {
        None
    };
    let mut roots = roots::Roots::new(&services.metadata, filesystem.as_deref());
    println!("{:#?}", services.blob.collect_garbage(&mut roots)?);
    Ok(())
}
