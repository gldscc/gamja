//! Thin WebDAV policy wrapper around [`auth::user::remote_files::RemoteFilesStorage`]
//! bridging `CatalogClient` + `FilesClient` into `webdav::Gateway` with zero local
//! `pool`, `filesystem`, or `s3` dependencies.

pub use auth::user::remote_files::FilesPortFactory;

use auth::user::remote_files::{RemoteFilesPolicy, RemoteFilesStorage as SharedRemoteFilesStorage};
use contracts::containers::Directory as CatalogDirectory;
use std::sync::Arc;

struct WebdavFilesPolicy {
    read_only: bool,
}

impl RemoteFilesPolicy for WebdavFilesPolicy {
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn cross_share_copy_error(&self) -> &'static str {
        "cross-share WebDAV copy is unsupported"
    }

    fn cross_share_move_error(&self) -> &'static str {
        "cross-share WebDAV move is unsupported"
    }
}

/// Remote file-share adapter bridging `CatalogClient` + `FilesClient` into `webdav::Gateway`.
pub struct RemoteFilesStorage {
    inner: SharedRemoteFilesStorage<WebdavFilesPolicy>,
}

impl RemoteFilesStorage {
    pub fn new(
        catalog: Arc<dyn CatalogDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
        read_only: bool,
    ) -> Self {
        Self {
            inner: SharedRemoteFilesStorage::with_policy(
                catalog,
                open_files,
                public_host,
                public_port,
                WebdavFilesPolicy { read_only },
            ),
        }
    }

    /// Invalidates the cached share list so the next lookup refreshes from the catalog.
    pub fn invalidate_cache(&self) {
        self.inner.invalidate_cache();
    }
}

auth::delegate_remote_files_storage!(RemoteFilesStorage => inner);

#[cfg(test)]
mod tests {
    use super::*;
    use auth::user::storage::Storage;
    use contracts::containers::{Container, Create, Kind as ContainerKind};
    use model::{DatasetId, Error, Result};
    use std::sync::atomic::AtomicBool;

    struct SingleShareCatalog;

    impl CatalogDirectory for SingleShareCatalog {
        fn containers(&self, _: ContainerKind) -> Result<Vec<Container>> {
            Ok(vec![Container {
                kind: ContainerKind::Share,
                name: "docs".into(),
                id: "share-docs".into(),
                dataset: 30,
                revision: 1,
                slot: 1,
                read_only: false,
            }])
        }
        fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
        fn create(&self, _: Create) -> Result<Container> {
            Err(Error::Unauthorized)
        }
        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }
    }

    #[test]
    fn webdav_policy_applies_read_only_and_cross_share_messages() {
        let storage = RemoteFilesStorage::new(
            Arc::new(SingleShareCatalog),
            Arc::new(|_| unreachable!("not invoked by shares or cross-share checks")),
            "localhost".into(),
            2049,
            true,
        );
        assert!(storage.shares()[0].read_only);
        assert!(storage.as_collection().is_some());
        assert!(storage.as_properties().is_some());
        storage.invalidate_cache();

        let cancel = AtomicBool::new(false);
        let copy_err = storage
            .copy("docs", "a.txt", "1:1:1", "media", "b.txt", &cancel)
            .unwrap_err();
        assert!(matches!(
            copy_err,
            Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "cross-share WebDAV copy is unsupported"
            ))
        ));
        let move_err = storage.move_item("docs", "a.txt", "1:1:1", "media", "b.txt", &cancel);
        assert!(matches!(
            move_err,
            Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "cross-share WebDAV move is unsupported"
            )))
        ));
    }
}
