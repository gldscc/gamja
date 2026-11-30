//! Bounded permission-filtered scanning for buckets, file shares, and container registries.

use super::PAGE_LIMIT;
use crate::user::{
    Access, Catalog as UserCatalog, registry::Registry as UserRegistry,
    storage::Storage as UserStorage,
};
use std::collections::{BTreeSet, VecDeque};

const MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_DIRS: usize = 256;
const MAX_REGISTRY_IMAGES_PER_REPO: usize = 64;
pub(super) const MAX_REGISTRY_REPOS_SCANNED: usize = 1024;

pub(super) fn scan_bucket_filtered(
    catalog: &dyn UserCatalog,
    access: &Access,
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

pub(super) fn scan_share_filtered(
    files: &dyn UserStorage,
    access: &Access,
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

pub(super) fn scan_registry_repo(
    registry: &dyn UserRegistry,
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
