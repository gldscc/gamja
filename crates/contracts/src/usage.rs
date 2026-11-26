//! Bounded per-storage logical usage telemetry contracts.
//! Missing measurements remain `None` (`null` in JSON) rather than fabricated zeros.

use model::Result;
use serde::{Deserialize, Serialize};

/// Maximum number of per-storage usage entries included in a single snapshot or user response.
pub const MAX_USAGE_SPACES: usize = 128;

/// Kind of logical storage space measured for usage telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageSpaceKind {
    Bucket,
    Share,
    Registry,
}

impl StorageSpaceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bucket => "bucket",
            Self::Share => "share",
            Self::Registry => "registry",
        }
    }
}

/// Logical usage telemetry for a single storage space (S3 bucket, file share, or OCI repository).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpaceUsage {
    pub kind: StorageSpaceKind,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub dataset: Option<u64>,
    #[serde(default)]
    pub logical_bytes: Option<u64>,
    #[serde(default)]
    pub stored_bytes: Option<u64>,
    #[serde(default)]
    pub item_count: Option<u64>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub updated_at_ms: Option<u64>,
}

/// Aggregate logical usage summary computed across a set of storage spaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageUsageSummary {
    #[serde(default)]
    pub total_logical_bytes: Option<u64>,
    #[serde(default)]
    pub total_stored_bytes: Option<u64>,
    #[serde(default)]
    pub total_items: Option<u64>,
    #[serde(default)]
    pub bucket_logical_bytes: Option<u64>,
    #[serde(default)]
    pub share_logical_bytes: Option<u64>,
    #[serde(default)]
    pub registry_logical_bytes: Option<u64>,
    #[serde(default)]
    pub bucket_count: usize,
    #[serde(default)]
    pub share_count: usize,
    #[serde(default)]
    pub registry_count: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub captured_at_ms: u64,
}

impl StorageUsageSummary {
    /// Compute an honest summary from `spaces`. Never fabricates `0` for unmeasured spaces:
    /// - When a category has `0` spaces, its logical bytes sum is `Some(0)`.
    /// - When a category has `> 0` spaces and all are `None`, its sum stays `None`.
    /// - `total_stored_bytes` stays `None` unless at least one space reports `stored_bytes`.
    /// - `truncated` is `true` if `list_truncated`, any space is `truncated`, or any space lacks
    ///   a `logical_bytes` measurement.
    pub fn from_spaces(
        spaces: &[StorageSpaceUsage],
        list_truncated: bool,
        captured_at_ms: u64,
    ) -> Self {
        let mut bucket_count = 0usize;
        let mut share_count = 0usize;
        let mut registry_count = 0usize;

        let mut total_logical: Option<u64> = None;
        let mut total_stored: Option<u64> = None;
        let mut total_items: Option<u64> = None;
        let mut bucket_logical: Option<u64> = None;
        let mut share_logical: Option<u64> = None;
        let mut registry_logical: Option<u64> = None;
        let mut truncated = list_truncated;

        for space in spaces {
            truncated |= space.truncated || space.logical_bytes.is_none();
            if let Some(bytes) = space.logical_bytes {
                total_logical = Some(total_logical.unwrap_or(0).saturating_add(bytes));
            }
            if let Some(bytes) = space.stored_bytes {
                total_stored = Some(total_stored.unwrap_or(0).saturating_add(bytes));
            }
            if let Some(items) = space.item_count {
                total_items = Some(total_items.unwrap_or(0).saturating_add(items));
            }
            match space.kind {
                StorageSpaceKind::Bucket => {
                    bucket_count += 1;
                    if let Some(bytes) = space.logical_bytes {
                        bucket_logical = Some(bucket_logical.unwrap_or(0).saturating_add(bytes));
                    }
                }
                StorageSpaceKind::Share => {
                    share_count += 1;
                    if let Some(bytes) = space.logical_bytes {
                        share_logical = Some(share_logical.unwrap_or(0).saturating_add(bytes));
                    }
                }
                StorageSpaceKind::Registry => {
                    registry_count += 1;
                    if let Some(bytes) = space.logical_bytes {
                        registry_logical =
                            Some(registry_logical.unwrap_or(0).saturating_add(bytes));
                    }
                }
            }
        }

        if spaces.is_empty() {
            total_logical = Some(0);
            total_items = Some(0);
        }
        if bucket_count == 0 {
            bucket_logical = Some(0);
        }
        if share_count == 0 {
            share_logical = Some(0);
        }
        if registry_count == 0 {
            registry_logical = Some(0);
        }

        Self {
            total_logical_bytes: total_logical,
            total_stored_bytes: total_stored,
            total_items,
            bucket_logical_bytes: bucket_logical,
            share_logical_bytes: share_logical,
            registry_logical_bytes: registry_logical,
            bucket_count,
            share_count,
            registry_count,
            truncated,
            captured_at_ms,
        }
    }
}

/// Response payload for `GET /console/api/user/usage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageUsageReport {
    pub summary: StorageUsageSummary,
    pub spaces: Vec<StorageSpaceUsage>,
}

/// Optional target-name scope passed by callers when only a subset of spaces is needed.
/// Carries storage identifiers only — never identity claims or authorization policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageScope {
    /// `None` = all buckets; `Some(vec)` = restrict scan to these bucket names/ids.
    pub buckets: Option<Vec<String>>,
    /// `None` = all shares; `Some(vec)` = restrict scan to these share ids/names.
    pub shares: Option<Vec<String>>,
    /// `None` = all registry repositories; `Some(vec)` = restrict scan to these repositories.
    pub registries: Option<Vec<String>>,
}

impl UsageScope {
    pub fn all() -> Self {
        Self::default()
    }
}

/// Synchronous bounded storage usage collector port.
/// Adapters never receive identity claims or decide authorization policy.
pub trait StorageUsageProvider: Send + Sync {
    fn collect_usage(&self, scope: &UsageScope) -> Result<StorageUsageReport>;
}

/// Sort spaces deterministically: highest measured `logical_bytes` first, then by `name` and `id`.
pub fn sort_spaces(spaces: &mut [StorageSpaceUsage]) {
    spaces.sort_by(|a, b| {
        b.logical_bytes
            .cmp(&a.logical_bytes)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.kind.cmp(&b.kind))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(
        kind: StorageSpaceKind,
        id: &str,
        logical_bytes: Option<u64>,
        stored_bytes: Option<u64>,
        item_count: Option<u64>,
        truncated: bool,
    ) -> StorageSpaceUsage {
        StorageSpaceUsage {
            kind,
            id: id.into(),
            name: id.into(),
            dataset: Some(1),
            logical_bytes,
            stored_bytes,
            item_count,
            truncated,
            read_only: false,
            owner: None,
            updated_at_ms: Some(1_700_000_000_000),
        }
    }

    #[test]
    fn summary_preserves_null_vs_zero_semantics() {
        let empty = StorageUsageSummary::from_spaces(&[], false, 100);
        assert_eq!(empty.total_logical_bytes, Some(0));
        assert_eq!(empty.total_stored_bytes, None);
        assert_eq!(empty.total_items, Some(0));
        assert_eq!(empty.bucket_logical_bytes, Some(0));
        assert_eq!(empty.share_logical_bytes, Some(0));
        assert_eq!(empty.registry_logical_bytes, Some(0));
        assert!(!empty.truncated);

        // Unmeasured bucket must NOT fabricate 0.
        let unmeasured = StorageUsageSummary::from_spaces(
            &[space(
                StorageSpaceKind::Bucket,
                "b1",
                None,
                None,
                None,
                false,
            )],
            false,
            200,
        );
        assert_eq!(unmeasured.total_logical_bytes, None);
        assert_eq!(unmeasured.bucket_logical_bytes, None);
        assert_eq!(unmeasured.total_items, None);
        assert_eq!(unmeasured.share_logical_bytes, Some(0));
        assert_eq!(unmeasured.bucket_count, 1);
        assert!(unmeasured.truncated);

        // Mixed measured + truncated spaces aggregate honestly.
        let mixed = StorageUsageSummary::from_spaces(
            &[
                space(
                    StorageSpaceKind::Bucket,
                    "b1",
                    Some(1024),
                    Some(512),
                    Some(4),
                    false,
                ),
                space(
                    StorageSpaceKind::Share,
                    "s1",
                    Some(2048),
                    None,
                    Some(8),
                    true,
                ),
                space(
                    StorageSpaceKind::Registry,
                    "app/api",
                    Some(4096),
                    None,
                    Some(2),
                    false,
                ),
            ],
            false,
            300,
        );
        assert_eq!(mixed.total_logical_bytes, Some(7168));
        assert_eq!(mixed.total_stored_bytes, Some(512));
        assert_eq!(mixed.total_items, Some(14));
        assert_eq!(mixed.bucket_logical_bytes, Some(1024));
        assert_eq!(mixed.share_logical_bytes, Some(2048));
        assert_eq!(mixed.registry_logical_bytes, Some(4096));
        assert_eq!(mixed.bucket_count, 1);
        assert_eq!(mixed.share_count, 1);
        assert_eq!(mixed.registry_count, 1);
        assert!(mixed.truncated);
    }

    #[test]
    fn kind_strings_and_sorting_match_contract() {
        assert_eq!(StorageSpaceKind::Bucket.as_str(), "bucket");
        assert_eq!(StorageSpaceKind::Share.as_str(), "share");
        assert_eq!(StorageSpaceKind::Registry.as_str(), "registry");

        let mut spaces = vec![
            space(
                StorageSpaceKind::Bucket,
                "small",
                Some(10),
                None,
                Some(1),
                false,
            ),
            space(
                StorageSpaceKind::Registry,
                "unmeasured",
                None,
                None,
                None,
                true,
            ),
            space(
                StorageSpaceKind::Share,
                "large",
                Some(100),
                None,
                Some(2),
                false,
            ),
        ];
        sort_spaces(&mut spaces);
        assert_eq!(spaces[0].id, "large");
        assert_eq!(spaces[1].id, "small");
        assert_eq!(spaces[2].id, "unmeasured");
    }
}
