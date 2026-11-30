//! Permission-scoped per-storage logical usage endpoint (`GET /console/api/user/usage`).
//! Strictly enforces the authenticated user's RBAC / `viewer_range` permissions before returning
//! any space entry or summary total. Storage adapters never receive identity claims.

use super::*;
use crate::{
    identity::Identity,
    user::{Catalog as UserCatalog, registry::Grants, storage::Storage as UserStorage},
};
use contracts::usage::{
    MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage, StorageUsageReport, StorageUsageSummary,
    UsageScope, sort_spaces,
};
use model::time::unix_now_ms;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_DIRS: usize = 256;
const MAX_REGISTRY_IMAGES_PER_REPO: usize = 64;
const MAX_REGISTRY_REPOS_SCANNED: usize = 1024;
const PAGE_LIMIT: usize = 64;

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

impl Authority {
    pub(super) async fn user_usage(&self, cookie: &str) -> Result<Response<Full<Bytes>>> {
        if self.config.console.is_none() {
            return Err(Error::NotFound);
        }
        let _permit = self.enter()?;
        let (access, identity, range) = self.session_access_with_context(cookie, None).await?;

        let bucket_read_only: BTreeMap<String, bool> = range
            .spaces
            .buckets
            .targets
            .iter()
            .map(|t| (t.name.clone(), t.read_only))
            .collect();
        let share_read_only: BTreeMap<String, bool> = range
            .spaces
            .files
            .targets
            .iter()
            .map(|t| (t.id.clone(), t.read_only))
            .collect();

        let can_catalog_registry = if self.config.user_registry.is_some() {
            range.spaces.registry.can_catalog
        } else {
            access
                .rbac
                .as_ref()
                .map_or(access.is_admin, |p| p.allows("registry", "catalog", "*"))
        };

        // Pass only target names (never identity claims) so providers avoid scanning
        // unauthorized buckets/shares when catalog/files ports are wired.
        let scope = UsageScope {
            buckets: self.config.user_catalog.as_ref().map(|_| {
                range
                    .spaces
                    .buckets
                    .targets
                    .iter()
                    .map(|t| t.name.clone())
                    .collect()
            }),
            shares: self.config.user_files.as_ref().map(|_| {
                range
                    .spaces
                    .files
                    .targets
                    .iter()
                    .map(|t| t.id.clone())
                    .collect()
            }),
            registries: if !can_catalog_registry {
                Some(Vec::new())
            } else {
                None
            },
        };

        let permit = self
            .catalog_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("usage workers busy".into()))?;

        let usage_provider = self.config.user_usage.clone();
        let user_catalog = self.config.user_catalog.clone();
        let user_files = self.config.user_files.clone();
        let user_registry = self.config.user_registry.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<StorageUsageReport> {
            let _permit = permit;
            let captured_at_ms = unix_now_ms();

            let (mut filtered, mut list_truncated) = if let Some(provider) = &usage_provider {
                let raw = provider.collect_usage(&scope)?;
                // Only treat the provider's summary truncation as list-level truncation when the
                // provider actually reached the space-count cap; otherwise per-space `truncated`
                // flags drive `summary.truncated` so unauthorized spaces cannot leak their flag.
                let list_cap_hit = raw.summary.truncated && raw.spaces.len() >= MAX_USAGE_SPACES;
                let mut kept = Vec::with_capacity(raw.spaces.len().min(MAX_USAGE_SPACES));
                for mut space in raw.spaces {
                    match space.kind {
                        StorageSpaceKind::Bucket => {
                            let bucket_name = if !space.name.is_empty() {
                                space.name.as_str()
                            } else {
                                space.id.as_str()
                            };
                            if !access
                                .allows("s3:ListBucket", &format!("arn:aws:s3:::{bucket_name}"))
                            {
                                continue;
                            }
                            space.read_only = bucket_read_only
                                .get(bucket_name)
                                .copied()
                                .unwrap_or_else(|| {
                                    let arn = format!("arn:aws:s3:::{bucket_name}/*");
                                    !access.allows("s3:PutObject", &arn)
                                        && !access.allows("s3:DeleteObject", &arn)
                                });
                            if !has_full_bucket_read(&access, bucket_name) {
                                // Caller only has partial prefix access inside this bucket. Never
                                // leak whole-bucket byte counts from unauthorized prefixes.
                                if let Some(cat) = user_catalog.as_deref() {
                                    let (bytes, items, truncated, updated_at_ms) =
                                        scan_bucket_filtered(cat, &access, bucket_name);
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
                            kept.push(space);
                        }
                        StorageSpaceKind::Share => {
                            if !access.resource("shares", "get", &space.id) {
                                continue;
                            }
                            space.read_only = space.read_only
                                || share_read_only.get(&space.id).copied().unwrap_or_else(|| {
                                    let root = format!("{}/", space.id);
                                    !access.resource("files", "put", &root)
                                        && !access.resource("files", "delete", &root)
                                });
                            if !has_full_share_read(&access, &space.id) {
                                if let Some(files) = user_files.as_deref() {
                                    let (bytes, items, truncated, updated_at_ms) =
                                        scan_share_filtered(files, &access, &space.id);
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
                            kept.push(space);
                        }
                        StorageSpaceKind::Registry => {
                            if !can_catalog_registry {
                                continue;
                            }
                            let repo_name = if !space.name.is_empty() {
                                space.name.as_str()
                            } else {
                                space.id.as_str()
                            };
                            let (can_pull, can_write) = registry_repo_access(
                                user_registry.as_deref(),
                                &access,
                                identity.as_ref(),
                                repo_name,
                            );
                            if !can_pull {
                                continue;
                            }
                            space.read_only = !can_write;
                            kept.push(space);
                        }
                    }
                }
                (kept, list_cap_hit)
            } else {
                // Fallback path already filters spaces and scans entries per caller permissions.
                collect_fallback_spaces(FallbackSpaceSources {
                    user_catalog: user_catalog.as_deref(),
                    user_files: user_files.as_deref(),
                    user_registry: user_registry.as_deref(),
                    access: &access,
                    identity: identity.as_ref(),
                    can_catalog_registry,
                    bucket_read_only: &bucket_read_only,
                    share_read_only: &share_read_only,
                })
            };

            sort_spaces(&mut filtered);
            if filtered.len() > MAX_USAGE_SPACES {
                filtered.truncate(MAX_USAGE_SPACES);
                list_truncated = true;
            }
            let summary =
                StorageUsageSummary::from_spaces(&filtered, list_truncated, captured_at_ms);
            Ok(StorageUsageReport {
                summary,
                spaces: filtered,
            })
        })
        .await
        .map_err(|_| Error::ResourceExhausted("usage worker failed".into()))??;

        catalog_json(&report)
    }
}

fn has_full_bucket_read(access: &crate::user::Access, bucket: &str) -> bool {
    if let Some(rbac) = &access.rbac {
        return rbac.subtree("objects", "get", &format!("{bucket}/"));
    }
    if let Some(policy) = &access.policy {
        return policy.covers_bucket_objects(bucket);
    }
    true
}

fn has_full_share_read(access: &crate::user::Access, share_id: &str) -> bool {
    if let Some(rbac) = &access.rbac {
        let prefix = format!("{share_id}/");
        return rbac.subtree("files", "get", &prefix) && rbac.subtree("files", "list", &prefix);
    }
    access.is_admin
}

fn registry_repo_access(
    registry: Option<&dyn crate::user::registry::Registry>,
    access: &crate::user::Access,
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

fn scan_bucket_filtered(
    catalog: &dyn UserCatalog,
    access: &crate::user::Access,
    bucket: &str,
) -> (Option<u64>, Option<u64>, bool, Option<u64>) {
    let mut after: Option<String> = None;
    let mut scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut item_count = 0u64;
    let mut latest_ms: Option<u64> = None;
    let mut truncated = false;

    loop {
        let Ok(page) = catalog.list(bucket, "", after.as_deref(), PAGE_LIMIT) else {
            return (None, None, true, None);
        };
        for (idx, entry) in page.objects.iter().enumerate() {
            scanned += 1;
            let visible = access.visible(bucket, &entry.key)
                && access.allows(
                    "s3:GetObject",
                    &format!("arn:aws:s3:::{bucket}/{}", entry.key),
                );
            if visible {
                logical_bytes = logical_bytes.saturating_add(entry.size);
                item_count = item_count.saturating_add(1);
                if let Some(secs) = entry.modified_unix_seconds {
                    let ms = secs.saturating_mul(1000);
                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                }
            }
            if scanned >= MAX_BUCKET_SCAN_ITEMS {
                truncated = idx + 1 < page.objects.len() || page.next_cursor.is_some();
                return (Some(logical_bytes), Some(item_count), truncated, latest_ms);
            }
        }
        match page.next_cursor {
            Some(cursor) if !page.objects.is_empty() => after = Some(cursor),
            _ => break,
        }
    }
    (Some(logical_bytes), Some(item_count), truncated, latest_ms)
}

fn scan_share_filtered(
    files: &dyn UserStorage,
    access: &crate::user::Access,
    share_id: &str,
) -> (Option<u64>, Option<u64>, bool, Option<u64>) {
    let mut queue = VecDeque::new();
    if !access.resource("files", "list", &format!("{share_id}/")) {
        return (Some(0), Some(0), false, None);
    }
    queue.push_back(String::new());
    let mut dirs_visited = 0usize;
    let mut items_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut item_count = 0u64;
    let mut latest_ms: Option<u64> = None;
    let mut truncated = false;

    while let Some(dir_path) = queue.pop_front() {
        if dirs_visited >= MAX_SHARE_SCAN_DIRS {
            truncated = true;
            break;
        }
        dirs_visited += 1;
        let mut after: Option<String> = None;
        loop {
            let Ok(page) = files.list(share_id, &dir_path, after.as_deref(), PAGE_LIMIT) else {
                if dirs_visited == 1 && item_count == 0 {
                    return (None, None, true, None);
                }
                truncated = true;
                break;
            };
            for (idx, node) in page.entries.iter().enumerate() {
                items_scanned += 1;
                let rel = if dir_path.is_empty() {
                    node.name.clone()
                } else {
                    format!("{dir_path}/{}", node.name)
                };
                if node.kind == "directory" {
                    if access.resource("files", "list", &format!("{share_id}/{rel}/")) {
                        if dirs_visited + queue.len() < MAX_SHARE_SCAN_DIRS {
                            queue.push_back(rel);
                        } else {
                            truncated = true;
                        }
                    }
                } else if access.resource("files", "get", &format!("{share_id}/{rel}")) {
                    logical_bytes = logical_bytes.saturating_add(node.size);
                    item_count = item_count.saturating_add(1);
                    if node.modified_unix_seconds > 0 {
                        let ms = (node.modified_unix_seconds as u64).saturating_mul(1000);
                        latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                    }
                }
                if items_scanned >= MAX_SHARE_SCAN_ITEMS {
                    truncated |= idx + 1 < page.entries.len()
                        || page.next_cursor.is_some()
                        || !queue.is_empty();
                    return (Some(logical_bytes), Some(item_count), truncated, latest_ms);
                }
            }
            match page.next_cursor {
                Some(cursor) if !page.entries.is_empty() => after = Some(cursor),
                _ => break,
            }
        }
    }
    (Some(logical_bytes), Some(item_count), truncated, latest_ms)
}

struct FallbackSpaceSources<'a> {
    user_catalog: Option<&'a dyn UserCatalog>,
    user_files: Option<&'a dyn UserStorage>,
    user_registry: Option<&'a dyn crate::user::registry::Registry>,
    access: &'a crate::user::Access,
    identity: Option<&'a Identity>,
    can_catalog_registry: bool,
    bucket_read_only: &'a BTreeMap<String, bool>,
    share_read_only: &'a BTreeMap<String, bool>,
}

fn collect_fallback_spaces(src: FallbackSpaceSources<'_>) -> (Vec<StorageSpaceUsage>, bool) {
    let FallbackSpaceSources {
        user_catalog,
        user_files,
        user_registry,
        access,
        identity,
        can_catalog_registry,
        bucket_read_only,
        share_read_only,
    } = src;
    let mut spaces = Vec::new();
    let mut list_truncated = false;

    if let Some(catalog) = user_catalog {
        let mut authorized_buckets = 0usize;
        for bucket in catalog.buckets() {
            if !access.allows("s3:ListBucket", &format!("arn:aws:s3:::{bucket}")) {
                continue;
            }
            if authorized_buckets >= MAX_USAGE_SPACES {
                list_truncated = true;
                break;
            }
            authorized_buckets += 1;
            let (logical_bytes, item_count, truncated, updated_at_ms) =
                scan_bucket_filtered(catalog, access, &bucket);
            spaces.push(StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: bucket.clone(),
                name: bucket.clone(),
                dataset: None,
                logical_bytes,
                stored_bytes: None,
                item_count,
                truncated,
                read_only: bucket_read_only.get(&bucket).copied().unwrap_or(true),
                owner: None,
                updated_at_ms,
            });
        }
    }

    if let Some(files) = user_files {
        let mut authorized_shares = 0usize;
        for share in files.shares() {
            if !access.resource("shares", "get", &share.id) {
                continue;
            }
            if authorized_shares >= MAX_USAGE_SPACES {
                list_truncated = true;
                break;
            }
            authorized_shares += 1;
            let (logical_bytes, item_count, truncated, updated_at_ms) =
                scan_share_filtered(files, access, &share.id);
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
                    || share_read_only.get(&share.id).copied().unwrap_or(true),
                owner: None,
                updated_at_ms,
            });
        }
    }

    if can_catalog_registry && let Some(registry) = user_registry {
        let mut after: Option<String> = None;
        let mut scanned_raw = 0usize;
        let mut authorized_repos = 0usize;
        loop {
            let Ok(page) = registry.repositories("", after.as_deref(), PAGE_LIMIT) else {
                list_truncated = true;
                break;
            };
            for (idx, repo) in page.items.iter().enumerate() {
                scanned_raw += 1;
                let (can_pull, can_write) =
                    registry_repo_access(Some(registry), access, identity, repo);
                if can_pull {
                    if authorized_repos >= MAX_USAGE_SPACES {
                        list_truncated = true;
                        return (spaces, list_truncated);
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
                    if idx + 1 < page.items.len() || page.next_cursor.is_some() {
                        list_truncated = true;
                    }
                    return (spaces, list_truncated);
                }
            }
            match page.next_cursor {
                Some(cursor) if !page.items.is_empty() => after = Some(cursor),
                _ => break,
            }
        }
    }

    (spaces, list_truncated)
}

fn scan_registry_repo(
    registry: &dyn crate::user::registry::Registry,
    repo: &str,
) -> (Option<u64>, Option<u64>, bool) {
    let mut after: Option<String> = None;
    let mut images_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut any_measured = false;
    let mut truncated = false;
    let mut seen_layers = BTreeSet::new();

    loop {
        let Ok(page) = registry.images(repo, true, after.as_deref(), 20) else {
            return (None, None, true);
        };
        if page.items.is_empty() && images_scanned == 0 {
            return (Some(0), Some(0), false);
        }
        for (idx, img) in page.items.iter().enumerate() {
            images_scanned += 1;
            if let Ok(manifest) = registry.manifest(repo, &img.digest) {
                any_measured = true;
                logical_bytes = logical_bytes.saturating_add(manifest.image.manifest_bytes);
                if manifest.layers.is_empty() {
                    if let Some(bytes) = manifest.image_bytes {
                        logical_bytes = logical_bytes.saturating_add(bytes);
                    }
                } else {
                    for layer in &manifest.layers {
                        if seen_layers.insert(layer.digest.clone()) {
                            logical_bytes = logical_bytes.saturating_add(layer.size);
                        }
                    }
                }
                truncated |= manifest.descriptors_truncated;
            } else {
                truncated = true;
            }
            if images_scanned >= MAX_REGISTRY_IMAGES_PER_REPO {
                truncated |= idx + 1 < page.items.len() || page.next_cursor.is_some();
                return (
                    if any_measured {
                        Some(logical_bytes)
                    } else {
                        None
                    },
                    Some(images_scanned as u64),
                    truncated,
                );
            }
        }
        match page.next_cursor {
            Some(cursor) if !page.items.is_empty() => after = Some(cursor),
            _ => break,
        }
    }
    (
        if any_measured || images_scanned == 0 {
            Some(logical_bytes)
        } else {
            None
        },
        Some(images_scanned as u64),
        truncated,
    )
}
