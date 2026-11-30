//! Permission-filtered storage usage collection (provider filtering and fallback assembly).

use super::PAGE_LIMIT;
use super::scan::{
    MAX_REGISTRY_REPOS_SCANNED, scan_bucket_filtered, scan_registry_repo, scan_share_filtered,
};
use crate::{
    identity::Identity,
    user::{
        Access, Catalog as UserCatalog,
        registry::{Grants, Registry as UserRegistry},
        storage::Storage as UserStorage,
    },
};
use contracts::usage::{
    MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage, StorageUsageProvider,
    StorageUsageReport, StorageUsageSummary, UsageScope, sort_spaces,
};
use model::{Result, time::unix_now_ms};
use std::collections::BTreeMap;

pub(super) struct UsageCollectContext<'a> {
    pub(super) usage_provider: Option<&'a dyn StorageUsageProvider>,
    pub(super) user_catalog: Option<&'a dyn UserCatalog>,
    pub(super) user_files: Option<&'a dyn UserStorage>,
    pub(super) user_registry: Option<&'a dyn UserRegistry>,
    pub(super) access: &'a Access,
    pub(super) identity: Option<&'a Identity>,
    pub(super) can_catalog_registry: bool,
    pub(super) bucket_read_only: &'a BTreeMap<String, bool>,
    pub(super) share_read_only: &'a BTreeMap<String, bool>,
    pub(super) scope: &'a UsageScope,
}

pub(super) fn collect_usage_report(ctx: UsageCollectContext<'_>) -> Result<StorageUsageReport> {
    let captured_at_ms = unix_now_ms();
    let (mut filtered, mut list_truncated) = if let Some(provider) = ctx.usage_provider {
        filter_provider_spaces(provider, &ctx)?
    } else {
        // Fallback path already filters spaces and scans entries per caller permissions.
        collect_fallback_spaces(&ctx)
    };

    sort_spaces(&mut filtered);
    if filtered.len() > MAX_USAGE_SPACES {
        filtered.truncate(MAX_USAGE_SPACES);
        list_truncated = true;
    }
    let summary = StorageUsageSummary::from_spaces(&filtered, list_truncated, captured_at_ms);
    Ok(StorageUsageReport {
        summary,
        spaces: filtered,
    })
}

fn filter_provider_spaces(
    provider: &dyn StorageUsageProvider,
    ctx: &UsageCollectContext<'_>,
) -> Result<(Vec<StorageSpaceUsage>, bool)> {
    let raw = provider.collect_usage(ctx.scope)?;
    // Only treat the provider's summary truncation as list-level truncation when the
    // provider actually reached the space-count cap; otherwise per-space `truncated`
    // flags drive `summary.truncated` so unauthorized spaces cannot leak their flag.
    let list_cap_hit = raw.summary.truncated && raw.spaces.len() >= MAX_USAGE_SPACES;
    let mut kept = Vec::with_capacity(raw.spaces.len().min(MAX_USAGE_SPACES));

    for mut space in raw.spaces {
        match space.kind {
            StorageSpaceKind::Bucket => {
                if !filter_bucket_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
            StorageSpaceKind::Share => {
                if !filter_share_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
            StorageSpaceKind::Registry => {
                if !filter_registry_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
        }
    }

    Ok((kept, list_cap_hit))
}

fn filter_bucket_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    let bucket_name = non_empty_name_or_id(space).to_owned();
    if !ctx
        .access
        .allows("s3:ListBucket", &format!("arn:aws:s3:::{bucket_name}"))
    {
        return false;
    }
    space.read_only = ctx
        .bucket_read_only
        .get(&bucket_name)
        .copied()
        .unwrap_or_else(|| {
            let arn = format!("arn:aws:s3:::{bucket_name}/*");
            !ctx.access.allows("s3:PutObject", &arn) && !ctx.access.allows("s3:DeleteObject", &arn)
        });
    if !has_full_bucket_read(ctx.access, &bucket_name) {
        // Caller only has partial prefix access inside this bucket. Never
        // leak whole-bucket byte counts from unauthorized prefixes.
        if let Some(cat) = ctx.user_catalog {
            let (bytes, items, truncated, updated_at_ms) =
                scan_bucket_filtered(cat, ctx.access, &bucket_name);
            space.logical_bytes = bytes;
            space.stored_bytes = None;
            space.item_count = items;
            space.truncated = truncated;
            space.updated_at_ms = updated_at_ms;
        } else {
            space.logical_bytes = None;
            space.stored_bytes = None;
            space.item_count = None;
            space.truncated = true;
        }
    }
    true
}

fn filter_share_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    if !ctx.access.resource("shares", "get", &space.id) {
        return false;
    }
    space.read_only = space.read_only
        || ctx
            .share_read_only
            .get(&space.id)
            .copied()
            .unwrap_or_else(|| {
                let root = format!("{}/", space.id);
                !ctx.access.resource("files", "put", &root)
                    && !ctx.access.resource("files", "delete", &root)
            });
    if !has_full_share_read(ctx.access, &space.id) {
        if let Some(files) = ctx.user_files {
            let (bytes, items, truncated, updated_at_ms) =
                scan_share_filtered(files, ctx.access, &space.id);
            space.logical_bytes = bytes;
            space.stored_bytes = None;
            space.item_count = items;
            space.truncated = truncated;
            space.updated_at_ms = updated_at_ms;
        } else {
            space.logical_bytes = None;
            space.stored_bytes = None;
            space.item_count = None;
            space.truncated = true;
        }
    }
    true
}

fn filter_registry_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    if !ctx.can_catalog_registry {
        return false;
    }
    let repo_name = non_empty_name_or_id(space);
    let (can_pull, can_write) =
        registry_repo_access(ctx.user_registry, ctx.access, ctx.identity, repo_name);
    if !can_pull {
        return false;
    }
    space.read_only = !can_write;
    true
}

fn non_empty_name_or_id(space: &StorageSpaceUsage) -> &str {
    if !space.name.is_empty() {
        space.name.as_str()
    } else {
        space.id.as_str()
    }
}

fn collect_fallback_spaces(ctx: &UsageCollectContext<'_>) -> (Vec<StorageSpaceUsage>, bool) {
    let mut spaces = Vec::new();
    let mut list_truncated = false;

    if let Some(catalog) = ctx.user_catalog {
        list_truncated |= collect_fallback_buckets(catalog, ctx, &mut spaces);
    }
    if let Some(files) = ctx.user_files {
        list_truncated |= collect_fallback_shares(files, ctx, &mut spaces);
    }
    if ctx.can_catalog_registry
        && let Some(registry) = ctx.user_registry
    {
        list_truncated |= collect_fallback_registries(registry, ctx, &mut spaces);
    }

    (spaces, list_truncated)
}

fn collect_fallback_buckets(
    catalog: &dyn UserCatalog,
    ctx: &UsageCollectContext<'_>,
    spaces: &mut Vec<StorageSpaceUsage>,
) -> bool {
    let mut authorized_buckets = 0usize;
    for bucket in catalog.buckets() {
        if !ctx
            .access
            .allows("s3:ListBucket", &format!("arn:aws:s3:::{bucket}"))
        {
            continue;
        }
        if authorized_buckets >= MAX_USAGE_SPACES {
            return true;
        }
        authorized_buckets += 1;
        let (logical_bytes, item_count, truncated, updated_at_ms) =
            scan_bucket_filtered(catalog, ctx.access, &bucket);
        spaces.push(StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: bucket.clone(),
            name: bucket.clone(),
            dataset: None,
            logical_bytes,
            stored_bytes: None,
            item_count,
            truncated,
            read_only: ctx.bucket_read_only.get(&bucket).copied().unwrap_or(true),
            owner: None,
            updated_at_ms,
        });
    }
    false
}

fn collect_fallback_shares(
    files: &dyn UserStorage,
    ctx: &UsageCollectContext<'_>,
    spaces: &mut Vec<StorageSpaceUsage>,
) -> bool {
    let mut authorized_shares = 0usize;
    for share in files.shares() {
        if !ctx.access.resource("shares", "get", &share.id) {
            continue;
        }
        if authorized_shares >= MAX_USAGE_SPACES {
            return true;
        }
        authorized_shares += 1;
        let (logical_bytes, item_count, truncated, updated_at_ms) =
            scan_share_filtered(files, ctx.access, &share.id);
        spaces.push(StorageSpaceUsage {
            kind: StorageSpaceKind::Share,
            id: share.id.clone(),
            name: share.name,
            dataset: None,
            logical_bytes,
            stored_bytes: None,
            item_count,
            truncated,
            read_only: share.read_only
                || ctx.share_read_only.get(&share.id).copied().unwrap_or(true),
            owner: None,
            updated_at_ms,
        });
    }
    false
}

fn collect_fallback_registries(
    registry: &dyn UserRegistry,
    ctx: &UsageCollectContext<'_>,
    spaces: &mut Vec<StorageSpaceUsage>,
) -> bool {
    let mut after: Option<String> = None;
    let mut scanned_raw = 0usize;
    let mut authorized_repos = 0usize;
    loop {
        let Ok(page) = registry.repositories("", after.as_deref(), PAGE_LIMIT) else {
            return true;
        };
        for (idx, repo) in page.items.iter().enumerate() {
            scanned_raw += 1;
            let (can_pull, can_write) =
                registry_repo_access(Some(registry), ctx.access, ctx.identity, repo);
            if can_pull {
                if authorized_repos >= MAX_USAGE_SPACES {
                    return true;
                }
                authorized_repos += 1;
                let (logical_bytes, item_count, truncated) = scan_registry_repo(registry, repo);
                spaces.push(StorageSpaceUsage {
                    kind: StorageSpaceKind::Registry,
                    id: repo.clone(),
                    name: repo.clone(),
                    dataset: None,
                    logical_bytes,
                    stored_bytes: None,
                    item_count,
                    truncated,
                    read_only: !can_write,
                    owner: None,
                    updated_at_ms: None,
                });
            }
            if scanned_raw >= MAX_REGISTRY_REPOS_SCANNED {
                return idx + 1 < page.items.len() || page.next_cursor.is_some();
            }
        }
        match page.next_cursor {
            Some(cursor) if !page.items.is_empty() => after = Some(cursor),
            _ => return false,
        }
    }
}

fn all_registry_grants() -> Grants {
    Grants {
        any_access: true,
        any_pull: true,
        any_push: true,
        catalog: true,
        pull: true,
        push: true,
        delete: true,
        ..Default::default()
    }
}

fn has_full_bucket_read(access: &Access, bucket: &str) -> bool {
    if let Some(rbac) = &access.rbac {
        return rbac.subtree("objects", "get", &format!("{bucket}/"));
    }
    if let Some(policy) = &access.policy {
        return policy.covers_bucket_objects(bucket);
    }
    true
}

fn has_full_share_read(access: &Access, share_id: &str) -> bool {
    if let Some(rbac) = &access.rbac {
        let prefix = format!("{share_id}/");
        return rbac.subtree("files", "get", &prefix) && rbac.subtree("files", "list", &prefix);
    }
    access.is_admin
}

fn registry_repo_access(
    registry: Option<&dyn UserRegistry>,
    access: &Access,
    identity: Option<&Identity>,
    repo: &str,
) -> (bool, bool) {
    if let Some(port) = registry {
        let grants = identity.map_or_else(all_registry_grants, |id| port.grants(id, Some(repo)));
        let rbac_allows = |action: &str| {
            identity.is_none()
                || access
                    .rbac
                    .as_ref()
                    .is_none_or(|p| p.allows("registry", action, repo))
        };
        let can_pull = grants.pull && rbac_allows("pull");
        let can_push = grants.push && rbac_allows("push");
        let can_delete = grants.delete && rbac_allows("delete");
        (can_pull, can_push || can_delete)
    } else if let Some(rbac) = &access.rbac {
        let can_pull = rbac.allows("registry", "pull", repo);
        let can_write =
            rbac.allows("registry", "push", repo) || rbac.allows("registry", "delete", repo);
        (can_pull, can_write)
    } else {
        (access.is_admin, access.is_admin)
    }
}
