//! Explicit offline migrations copy into new image files; source images stay unchanged.
pub(crate) mod image;

use crate::{
    Pool,
    blob::NativeBlob,
    owner::format::{FORMAT_KEY, PoolFormat},
};
use model::{Error, Result};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

/// Migrate one inactive v1 image into a new shared-Manifest image.
/// A failed destination is incomplete and must not be activated. The source remains intact.
/// Multi-member groups require a separate coordinated migration and are rejected by Group::open.
pub fn manifest_image(source: &Path, destination: &Path, limits: Limits) -> Result<()> {
    Store::inspect_owned_image(source, limits.clone(), |snapshot, metadata, input| {
        let format = PoolFormat::read(snapshot.get(FORMAT_KEY)?.as_deref())?;
        if format.files_bound() {
            return Err(Error::InvalidArgument(
                "image-only migration cannot copy a Files journal binding",
            ));
        }
        if matches!(
            format,
            PoolFormat::SharedApproval | PoolFormat::MigratingBlockApproval
        ) {
            return Err(Error::InvalidArgument(
                "image-only migration cannot copy a shared approval binding",
            ));
        }
        let mut output = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(destination)?;
        output.set_permissions(metadata.permissions())?;
        image::SparseCopy::new().copy(input, &mut output, metadata.len())?;
        drop(output);
        migrate_copied_manifest(destination, limits)
    })
}

fn migrate_copied_manifest(destination: &Path, limits: Limits) -> Result<()> {
    let paths = [destination.to_path_buf()];
    {
        let store = Arc::new(Store::new(Group::open(&paths)?, limits.clone())?);
        NativeBlob::migrate_manifest_schema(store)?;
    }
    let pool = Pool::open_for_maintenance(&paths, limits)?;
    drop(pool);
    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_binding_refuses_image_migration_before_creating_the_target() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("files.img");
        let destination = directory.path().join("target.img");
        let limits = Limits::default();
        let dataset = model::DatasetId(7);
        let pool = Pool::create_image(&source, 16 << 20, limits.clone())?;
        pool.filesystem(dataset, true)?;
        drop(pool);
        Pool::provision_files_journal(std::slice::from_ref(&source), limits.clone(), dataset)?;
        let digest = || -> Result<_> {
            let mut hash = blake3::Hasher::new();
            hash.update_reader(File::open(&source)?)?;
            Ok(hash.finalize())
        };
        let before = digest()?;
        assert!(matches!(
            manifest_image(&source, &destination, limits),
            Err(Error::InvalidArgument(
                "image-only migration cannot copy a Files journal binding"
            ))
        ));
        assert!(!destination.exists());
        assert_eq!(digest()?, before);
        Ok(())
    }
}
