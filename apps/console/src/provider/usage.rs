//! Bounded per-storage logical usage aggregator across buckets, file shares, and OCI registry.

use crate::{
    registry_view::RemoteRegistryView,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
};
use contracts::usage::{
    MAX_USAGE_SPACES, StorageUsageProvider, StorageUsageReport, StorageUsageSummary, UsageScope,
    sort_spaces,
};
use dashboard::provider::now_ms;
use model::Result;
use std::sync::Arc;

const DEFAULT_MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_DIRS: usize = 256;
const DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO: usize = 64;

/// Bounded per-storage logical usage aggregator across buckets, file shares, and OCI registry.
/// Carries no identity claims and makes no authorization decisions.
pub struct ConsoleUsageProvider {
    buckets: Arc<RemoteBucketStorage>,
    shares: Arc<RemoteFileShareStorage>,
    registry: Option<Arc<RemoteRegistryView>>,
    max_bucket_items: usize,
    max_share_items: usize,
    max_share_dirs: usize,
    max_registry_images: usize,
}

impl ConsoleUsageProvider {
    pub fn new(
        buckets: Arc<RemoteBucketStorage>,
        shares: Arc<RemoteFileShareStorage>,
        registry: Option<Arc<RemoteRegistryView>>,
    ) -> Self {
        Self {
            buckets,
            shares,
            registry,
            max_bucket_items: DEFAULT_MAX_BUCKET_SCAN_ITEMS,
            max_share_items: DEFAULT_MAX_SHARE_SCAN_ITEMS,
            max_share_dirs: DEFAULT_MAX_SHARE_SCAN_DIRS,
            max_registry_images: DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO,
        }
    }

    pub fn with_bounds(
        mut self,
        max_bucket_items: usize,
        max_share_items: usize,
        max_share_dirs: usize,
        max_registry_images: usize,
    ) -> Self {
        self.max_bucket_items = max_bucket_items.max(1);
        self.max_share_items = max_share_items.max(1);
        self.max_share_dirs = max_share_dirs.max(1);
        self.max_registry_images = max_registry_images.max(1);
        self
    }
}

impl StorageUsageProvider for ConsoleUsageProvider {
    fn collect_usage(&self, scope: &UsageScope) -> Result<StorageUsageReport> {
        let mut spaces = Vec::new();
        let mut list_truncated = false;

        if scope.buckets.as_deref() != Some(&[]) {
            match self
                .buckets
                .collect_usage(scope.buckets.as_deref(), self.max_bucket_items)
            {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        if scope.shares.as_deref() != Some(&[]) {
            match self.shares.collect_usage(
                scope.shares.as_deref(),
                self.max_share_items,
                self.max_share_dirs,
            ) {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        if let Some(reg) = &self.registry
            && scope.registries.as_deref() != Some(&[])
        {
            match reg.collect_usage(
                scope.registries.as_deref(),
                MAX_USAGE_SPACES,
                self.max_registry_images,
            ) {
                Ok((items, trunc)) => {
                    spaces.extend(items);
                    list_truncated |= trunc;
                }
                Err(_) => {
                    list_truncated = true;
                }
            }
        }

        sort_spaces(&mut spaces);
        if spaces.len() > MAX_USAGE_SPACES {
            spaces.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let summary = StorageUsageSummary::from_spaces(&spaces, list_truncated, now_ms());
        Ok(StorageUsageReport { summary, spaces })
    }
}
