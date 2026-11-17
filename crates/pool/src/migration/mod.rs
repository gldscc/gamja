//! Explicit offline migrations copy into new image files; source images stay unchanged.
mod image;

use crate::{Pool, blob::NativeBlob};
use model::Result;
use std::{path::Path, sync::Arc};
use volume::{Limits, Store, device::Group};

/// Migrate one inactive v1 image into a new shared-Manifest image.
/// A failed destination is incomplete and must not be activated. The source remains intact.
/// Multi-member groups require a separate coordinated migration and are rejected by Group::open.
pub fn manifest_image(source: &Path, destination: &Path, limits: Limits) -> Result<()> {
    let _source = image::copy_locked(source, destination)?;
    let paths = [destination.to_path_buf()];
    {
        let store = Arc::new(Store::new(Group::open(&paths)?, limits.clone())?);
        NativeBlob::migrate_manifest_schema(store)?;
    }
    let pool = Pool::open_for_maintenance(&paths, limits)?;
    drop(pool);
    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}
