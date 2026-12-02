//! Thin console wrapper around [`auth::user::remote_buckets::RemoteBucketStorage`].

use auth::user::remote_buckets::RemoteBucketStorage as AuthRemoteBucketStorage;
use contracts::{
    ObjectService, containers::Directory as ContainerDirectory, usage::StorageSpaceUsage,
};
use model::Result;
use std::sync::Arc;

/// Remote S3 bucket storage adapter for `gamja-console` backed by
/// [`auth::user::remote_buckets::RemoteBucketStorage`].
pub struct RemoteBucketStorage {
    inner: AuthRemoteBucketStorage,
}

impl RemoteBucketStorage {
    pub fn new(catalog: Arc<dyn ContainerDirectory>, objects: Arc<dyn ObjectService>) -> Self {
        Self {
            inner: AuthRemoteBucketStorage::new(catalog, objects),
        }
    }

    /// Invalidates cached bucket and share container lists so the next lookup refreshes.
    #[cfg(test)]
    pub fn invalidate_cache(&self) {
        self.inner.invalidate_cache();
    }

    /// Collect bounded logical usage telemetry across S3 buckets.
    /// Never fabricates zeros when a bucket cannot be scanned (`logical_bytes: None`).
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_items_per_bucket: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        self.inner.collect_usage(filter, max_items_per_bucket)
    }

    #[cfg(test)]
    pub(super) fn set_buckets_ttl(&self, ttl: std::time::Duration) {
        self.inner.set_cache_ttl(ttl);
    }
}

auth::delegate_remote_bucket_storage!(RemoteBucketStorage => inner);
