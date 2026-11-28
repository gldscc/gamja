//! Stateless remote S3 bucket & POSIX file-share adapters for `gamja-console`
//! over `PooledObjectClient`, `PooledFilesClient`, and `PooledCatalogClient`
//! (zero local `pool`, `volume`, `kv`, or `filesystem` dependencies).

mod buckets;
mod share_ops;
mod share_storage;
mod share_usage;
mod shares;
#[cfg(test)]
mod tests;

pub use buckets::RemoteBucketStorage;
pub use shares::{FilesPortFactory, RemoteFileShareStorage};

use contracts::{
    containers::Container,
    usage::{StorageSpaceKind, StorageSpaceUsage},
};

pub(super) fn unmeasured_space(kind: StorageSpaceKind, container: &Container) -> StorageSpaceUsage {
    let id = match kind {
        StorageSpaceKind::Bucket => container.name.clone(),
        StorageSpaceKind::Share | StorageSpaceKind::Registry => container.id.clone(),
    };
    StorageSpaceUsage {
        kind,
        id,
        name: container.name.clone(),
        dataset: Some(container.dataset),
        logical_bytes: None,
        stored_bytes: None,
        item_count: None,
        truncated: true,
        read_only: container.read_only,
        owner: None,
        updated_at_ms: None,
    }
}
