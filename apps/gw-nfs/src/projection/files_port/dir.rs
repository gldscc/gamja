//! Directory lookup, cursor-paged `readdir`, and overlay namespace operations for `ProjectionFilesPort`.

use super::{ProjectionFilesPort, io::map_proj_error};
use contracts::{
    files::{
        DirEntry, DirPage, FileKind, FileSetAttributes, FilesError, FilesResult, MAX_DIR_PAGE_LIMIT,
    },
    unified_view::{ProjectedDirPage, ProjectionActor},
};
use std::collections::{HashMap, VecDeque};

const MAX_COOKIE_CACHE_ENTRIES: usize = 16_384;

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
}

impl ProjectionFilesPort {
    fn cached_cursor_name(&self, directory: u64, cookie: u64) -> Option<String> {
        self.cursor_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(directory, cookie)
    }

    fn record_cursor_entries(&self, directory: u64, entries: &[DirEntry]) {
        let mut cache = self.cursor_cache.lock().unwrap_or_else(|e| e.into_inner());
        for entry in entries {
            cache.insert(directory, entry.cookie, entry.name.clone());
        }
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
                .map_err(map_proj_error)?;
            if page.entries.is_empty() || page.eof {
                return Ok(ProjectedDirPage {
                    entries: Vec::new(),
                    eof: true,
                });
            }
            skipped += page.entries.len() as u64;
            cursor = page.entries.last().map(|n| n.name.clone());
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
            .map_err(map_proj_error)
    }

    pub(super) fn dir_lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        if name == "." {
            return self.io_getattr(directory).map(|a| a.inode);
        }
        if name == ".." {
            return self.dir_parent(directory);
        }
        Ok(self.lookup_inode(directory, name)?.inode)
    }

    pub(super) fn dir_parent(&self, inode: u64) -> FilesResult<u64> {
        let node = self
            .port
            .getattr(&self.projection_id, inode, &self.principal, &self.roles)
            .map_err(map_proj_error)?;
        Ok(node.parent_inode)
    }

    pub(super) fn dir_readdir(
        &self,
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
                .map_err(map_proj_error)?
        } else if let Some(after_name) = self.cached_cursor_name(directory, after_cookie) {
            self.port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    Some(&after_name),
                    capped,
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?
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
            });
        }
        self.record_cursor_entries(directory, &entries);
        Ok(DirPage {
            entries,
            eof: page.eof,
        })
    }

    pub(super) fn dir_readdir_names(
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
            .map_err(map_proj_error)?;
        let entries = page
            .entries
            .into_iter()
            .map(|n| DirEntry {
                cookie: n.inode,
                name: n.name,
                inode: n.inode,
            })
            .collect();
        Ok(DirPage {
            entries,
            eof: page.eof,
        })
    }

    pub(super) fn dir_create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
    ) -> FilesResult<u64> {
        self.ensure_writable()?;
        let node = match kind {
            FileKind::File => self
                .port
                .create_overlay_file(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o644),
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?,
            FileKind::Directory => self
                .port
                .mkdir_overlay(
                    &self.projection_id,
                    directory,
                    name,
                    attributes.mode.unwrap_or(0o755),
                    &self.principal,
                    &self.roles,
                )
                .map_err(map_proj_error)?,
            FileKind::Symlink => {
                return Err(FilesError::invalid(
                    "symlinks are not supported in projected overlays",
                ));
            }
        };
        Ok(node.inode)
    }

    pub(super) fn dir_remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .unlink_overlay(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(map_proj_error)
    }

    pub(super) fn dir_rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.ensure_writable()?;
        self.port
            .rename_overlay(
                &self.projection_id,
                source_directory,
                source,
                target_directory,
                target,
                ProjectionActor::new(&self.principal, &self.roles),
            )
            .map_err(map_proj_error)
    }
}
