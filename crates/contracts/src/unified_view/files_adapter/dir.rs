#![forbid(unsafe_code)]
//! Directory paging (`select_nth_unstable_by` O(N + K log K) and bounded `CookieCursorCache`).

use super::ProjectedFilesAdapter;
use crate::{
    files::{DirEntry, DirPage, FilesError, FilesResult, MAX_DIR_PAGE_LIMIT},
    unified_view::{ProjectedDirPage, ProjectedInode},
};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};

const MAX_COOKIE_CACHE_ENTRIES: usize = 16_384;

/// Bounded FIFO cache mapping `(dir_inode, ordinal_cookie)` to the entry name cursor.
#[derive(Default)]
pub(super) struct CookieCursorCache {
    pub(super) by_cookie: HashMap<(u64, u64), String>,
    order: VecDeque<(u64, u64)>,
}

impl CookieCursorCache {
    fn get(&self, directory: u64, cookie: u64) -> Option<String> {
        self.by_cookie.get(&(directory, cookie)).cloned()
    }

    fn insert(&mut self, directory: u64, cookie: u64, name: String) {
        let key = (directory, cookie);
        if let Some(slot) = self.by_cookie.get_mut(&key) {
            *slot = name;
            return;
        }
        while self.order.len() >= MAX_COOKIE_CACHE_ENTRIES {
            if let Some(evicted) = self.order.pop_front() {
                self.by_cookie.remove(&evicted);
            }
        }
        self.order.push_back(key);
        self.by_cookie.insert(key, name);
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.by_cookie.clear();
        self.order.clear();
    }
}

impl ProjectedFilesAdapter {
    pub(super) fn readdir_select_nth_page(
        &self,
        directory: u64,
        limit: usize,
        limit_err: &'static str,
        keep: impl FnMut(&ProjectedInode) -> bool,
        mut cmp: impl FnMut(&ProjectedInode, &ProjectedInode) -> std::cmp::Ordering,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid(limit_err));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        let mut children = self
            .port
            .readdir(&self.projection_id, directory, &self.principal, &self.roles)
            .map_err(FilesError::from)?;
        children.retain(keep);
        if children.len() > capped + 1 {
            children.select_nth_unstable_by(capped, &mut cmp);
            children.truncate(capped + 1);
        }
        children.sort_unstable_by(cmp);
        let eof = children.len() <= capped;
        let entries = children
            .into_iter()
            .take(capped)
            .map(|node| DirEntry {
                cookie: node.inode,
                name: node.name,
                inode: node.inode,
                attrs: None,
            })
            .collect();
        Ok(DirPage { entries, eof })
    }

    pub(super) fn readdir_with_cursor_cache(
        &self,
        cache: &Mutex<CookieCursorCache>,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        if after_cookie == u64::MAX {
            return Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            });
        }
        let page = if after_cookie == 0 {
            self.port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    None,
                    capped,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?
        } else if let Some(after_name) = cache.lock().get(directory, after_cookie) {
            self.port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    Some(&after_name),
                    capped,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?
        } else {
            self.readdir_page_by_ordinal(directory, after_cookie, capped)?
        };

        let mut entries = Vec::with_capacity(page.entries.len());
        for (idx, node) in page.entries.into_iter().enumerate() {
            let cookie = after_cookie
                .checked_add(1 + idx as u64)
                .ok_or_else(|| FilesError::invalid("readdir cookie overflow"))?;
            entries.push(DirEntry {
                cookie,
                name: node.name,
                inode: node.inode,
                attrs: None,
            });
        }

        let mut guard = cache.lock();
        for entry in &entries {
            guard.insert(directory, entry.cookie, entry.name.clone());
        }
        Ok(DirPage {
            entries,
            eof: page.eof,
        })
    }

    fn readdir_page_by_ordinal(
        &self,
        directory: u64,
        skip_count: u64,
        limit: usize,
    ) -> FilesResult<ProjectedDirPage> {
        let mut skipped = 0u64;
        let mut cursor: Option<String> = None;
        while skipped < skip_count {
            let remaining = (skip_count - skipped).min(MAX_DIR_PAGE_LIMIT as u64) as usize;
            let page = self
                .port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    cursor.as_deref(),
                    remaining,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?;
            if page.entries.is_empty() || page.eof {
                return Ok(ProjectedDirPage {
                    entries: Vec::new(),
                    eof: true,
                });
            }
            skipped += page.entries.len() as u64;
            cursor = page.entries.last().map(|node| node.name.clone());
        }
        self.port
            .readdir_page(
                &self.projection_id,
                directory,
                cursor.as_deref(),
                limit,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)
    }

    pub(super) fn readdir_by_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir_names limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        let page = self
            .port
            .readdir_page(
                &self.projection_id,
                directory,
                after_name,
                capped,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)?;
        let entries = page
            .entries
            .into_iter()
            .map(|node| DirEntry {
                cookie: node.inode,
                name: node.name,
                inode: node.inode,
                attrs: None,
            })
            .collect();
        Ok(DirPage {
            entries,
            eof: page.eof,
        })
    }
}
