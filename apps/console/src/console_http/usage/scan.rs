//! Bounded permission-filtered scanning for partial-prefix bucket and file share usage.

use super::PAGE_LIMIT;
use crate::user_storage::Catalog as UserCatalog;
use auth::user::{Access, storage::Storage as UserStorage};
use contracts::authz::Arn;
use std::collections::VecDeque;

const MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_ITEMS: usize = 2048;
const MAX_SHARE_SCAN_DIRS: usize = 256;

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
                    contracts::iam_actions::s3::GET_OBJECT,
                    &Arn::s3_object(bucket, &entry.key).to_gamja_arn(),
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
    if !access.allows_share("list", share_id, "") {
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
                    if access.allows_share("list", share_id, &format!("{rel}/")) {
                        if dirs_visited + queue.len() < MAX_SHARE_SCAN_DIRS {
                            queue.push_back(rel);
                        } else {
                            truncated = true;
                        }
                    }
                } else if access.allows_share("get", share_id, &rel) {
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
