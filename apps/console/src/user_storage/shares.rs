//! Thin console policy wrapper around [`auth::user::remote_files::RemoteFilesStorage`].

pub use auth::user::remote_files::FilesPortFactory;
#[cfg(test)]
pub(super) use auth::user::remote_files::SHARE_CACHE_TTL as CONTAINER_CACHE_TTL;

use auth::user::remote_files::{RemoteFilesPolicy, RemoteFilesStorage};
use contracts::containers::Directory as ContainerDirectory;
use std::sync::Arc;

pub(super) struct ConsoleFilesPolicy;

impl RemoteFilesPolicy for ConsoleFilesPolicy {
    fn allow_conditional_overwrite(&self) -> bool {
        false
    }
}

/// Remote POSIX file-share storage adapter for `gamja-console` backed by
/// [`auth::user::remote_files::RemoteFilesStorage`].
pub struct RemoteFileShareStorage {
    pub(super) inner: RemoteFilesStorage<ConsoleFilesPolicy>,
}

impl RemoteFileShareStorage {
    pub fn new(
        catalog: Arc<dyn ContainerDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
    ) -> Self {
        Self {
            inner: RemoteFilesStorage::with_policy(
                catalog,
                open_files,
                public_host,
                public_port,
                ConsoleFilesPolicy,
            ),
        }
    }

    /// Invalidates cached share metadata so the next lookup refreshes from the catalog.
    #[cfg(test)]
    pub fn invalidate_cache(&self) {
        self.inner.invalidate_cache();
    }

    #[cfg(test)]
    pub(super) fn set_shares_ttl(&self, ttl: std::time::Duration) {
        self.inner.set_cache_ttl(ttl);
    }
}

auth::delegate_remote_files_storage!(RemoteFileShareStorage => inner);
