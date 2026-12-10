#![forbid(unsafe_code)]
//! Read-only and COW-branch-merged virtual POSIX metadata lookup and `readdir` traversal.

use super::{MAX_MERGED_SCAN, decode_inode_id};
use crate::{branch::BranchOverlayView, projection::keys};
use contracts::files::FilesError;
use contracts::unified_view::{
    ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
    ProjectionRef,
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

const MAX_SCAN: usize = volume::tree::MAX_SCAN;

/// Adapter unifying read-only snapshot access and copy-on-write branch overlay views so
/// directory traversal and inode resolution share a single open handle (preventing N+1 opens).
enum ProjectionReader {
    ReadOnly(volume::Snapshot),
    CowBranch(BranchOverlayView),
}

struct DentryScanBatch {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    next_after: Option<Vec<u8>>,
}

impl ProjectionReader {
    fn open(store: &Arc<Store>, mode: &ProjectionMode) -> Result<Self> {
        match mode {
            ProjectionMode::ReadOnly => Ok(Self::ReadOnly(store.snapshot()?)),
            ProjectionMode::CowBranchOverlay { branch_id } => Ok(Self::CowBranch(
                BranchOverlayView::open(Arc::clone(store), branch_id, None)?,
            )),
        }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::ReadOnly(snap) => Ok(snap.get(key)?.map(|v| v.as_slice().to_vec())),
            Self::CowBranch(view) => view.get(key),
        }
    }

    fn load_inode(&self, projection_id: &ProjectionId, inode: u64) -> Result<ProjectedInode> {
        let key = keys::proj_inode_key(projection_id, inode);
        let raw = self.get(&key)?.ok_or(Error::NotFound)?;
        keys::decode_inode(&raw)
    }

    fn max_scan_batch(&self) -> usize {
        match self {
            Self::ReadOnly(_) => MAX_SCAN,
            Self::CowBranch(_) => MAX_MERGED_SCAN,
        }
    }

    fn scan_prefix_batch(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        want: usize,
    ) -> Result<DentryScanBatch> {
        match self {
            Self::ReadOnly(snap) => {
                let batch = want.clamp(1, MAX_SCAN);
                let page = snap.scan_prefix(prefix, after, batch)?;
                if page.entries.is_empty() {
                    return Ok(DentryScanBatch {
                        entries: Vec::new(),
                        next_after: None,
                    });
                }
                let mut entries = Vec::with_capacity(page.entries.len());
                for (key, value) in &page.entries {
                    if !key.starts_with(prefix) {
                        return Ok(DentryScanBatch {
                            entries,
                            next_after: None,
                        });
                    }
                    entries.push((key.clone(), value.as_slice().to_vec()));
                }
                Ok(DentryScanBatch {
                    entries,
                    next_after: page.next_cursor.clone(),
                })
            }
            Self::CowBranch(view) => {
                let ask = want.saturating_add(1).min(MAX_MERGED_SCAN);
                let rows = view.scan_merged(prefix, after, ask)?;
                if rows.is_empty() {
                    return Ok(DentryScanBatch {
                        entries: Vec::new(),
                        next_after: None,
                    });
                }
                let row_count = rows.len();
                let take_count = row_count.min(want);
                let mut entries = Vec::with_capacity(take_count);
                for (key, value) in rows.iter().take(take_count) {
                    if !key.starts_with(prefix) {
                        return Ok(DentryScanBatch {
                            entries,
                            next_after: None,
                        });
                    }
                    entries.push((key.clone(), value.clone()));
                }
                let next_after = if row_count > want {
                    rows[want]
                        .0
                        .starts_with(prefix)
                        .then(|| entries.last().map(|(k, _)| k.clone()))
                        .flatten()
                } else if row_count < ask {
                    None
                } else {
                    let probe_after = entries.last().map(|(k, _)| k.as_slice());
                    let probe = view.scan_merged(prefix, probe_after, 1)?;
                    probe
                        .first()
                        .is_some_and(|(k, _)| k.starts_with(prefix))
                        .then(|| entries.last().map(|(k, _)| k.clone()))
                        .flatten()
                };
                Ok(DentryScanBatch {
                    entries,
                    next_after,
                })
            }
        }
    }
}

/// Prove that `mode`'s read path opens (for `CowBranchOverlay`: the branch view resolves).
///
/// The catalog publishes a projection only after this succeeds, so every visible projection
/// opens through the exact reader every lookup, `readdir`, and range read uses.
pub(in crate::projection) fn verify_readable(
    store: &Arc<Store>,
    mode: &ProjectionMode,
) -> Result<()> {
    ProjectionReader::open(store, mode).map(drop)
}

pub(in crate::projection) fn load_inode(
    store: &Arc<Store>,
    record: &ProjectionRef,
    inode: u64,
) -> Result<ProjectedInode> {
    let reader = ProjectionReader::open(store, &record.mode)?;
    reader.load_inode(&record.projection_id, inode)
}

pub(in crate::projection) fn lookup_child(
    store: &Arc<Store>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
) -> Result<ProjectedInode> {
    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    let reader = ProjectionReader::open(store, &record.mode)?;
    let parent = reader.load_inode(&record.projection_id, parent_inode)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let child_bytes = reader.get(&dkey)?.ok_or(Error::NotFound)?;
    let child_inode = decode_inode_id(&child_bytes)?;
    reader.load_inode(&record.projection_id, child_inode)
}

pub(in crate::projection) fn list_dir(
    store: &Arc<Store>,
    record: &ProjectionRef,
    dir_inode: u64,
) -> Result<Vec<ProjectedInode>> {
    let reader = ProjectionReader::open(store, &record.mode)?;
    let dir = reader.load_inode(&record.projection_id, dir_inode)?;
    if dir.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let prefix = keys::proj_dentry_prefix(&record.projection_id, dir_inode);
    let child_inodes = collect_dentries(&reader, &prefix)?;
    let mut entries = Vec::with_capacity(child_inodes.len());
    for (_, child_id) in child_inodes {
        entries.push(reader.load_inode(&record.projection_id, child_id)?);
    }
    Ok(entries)
}

pub(in crate::projection) fn list_dir_page(
    store: &Arc<Store>,
    record: &ProjectionRef,
    dir_inode: u64,
    after: Option<&str>,
    limit: usize,
) -> Result<ProjectedDirPage> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "readdir_page limit must be positive".into(),
        ));
    }
    let prefix = keys::proj_dentry_prefix(&record.projection_id, dir_inode);
    let after_key = after
        .map(|name| keys::proj_dentry_key(&record.projection_id, dir_inode, name))
        .transpose()?;
    let reader = ProjectionReader::open(store, &record.mode)?;
    let dir = reader.load_inode(&record.projection_id, dir_inode)?;
    if dir.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let (child_ids, eof) = collect_dentries_page(&reader, &prefix, after_key.as_deref(), limit)?;
    let mut entries = Vec::with_capacity(child_ids.len());
    for child_id in child_ids {
        entries.push(reader.load_inode(&record.projection_id, child_id)?);
    }
    Ok(ProjectedDirPage { entries, eof })
}

fn collect_dentries_page(
    reader: &ProjectionReader,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<u64>, bool)> {
    let mut child_ids = Vec::with_capacity(limit.min(reader.max_scan_batch()));
    let mut cursor: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
    loop {
        let want = (limit - child_ids.len()).min(reader.max_scan_batch());
        let batch = reader.scan_prefix_batch(prefix, cursor.as_deref(), want)?;
        if batch.entries.is_empty() {
            return Ok((child_ids, true));
        }
        for (key, value) in &batch.entries {
            keys::decode_dentry_name(key, prefix)?;
            child_ids.push(decode_inode_id(value)?);
        }
        if child_ids.len() >= limit || batch.next_after.is_none() {
            return Ok((child_ids, batch.next_after.is_none()));
        }
        cursor = batch.next_after;
    }
}

fn collect_dentries(reader: &ProjectionReader, prefix: &[u8]) -> Result<Vec<(String, u64)>> {
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let batch = reader.scan_prefix_batch(prefix, cursor.as_deref(), reader.max_scan_batch())?;
        if batch.entries.is_empty() {
            break;
        }
        for (key, value) in &batch.entries {
            let name = keys::decode_dentry_name(key, prefix)?.to_owned();
            out.push((name, decode_inode_id(value)?));
        }
        if batch.next_after.is_none() {
            break;
        }
        cursor = batch.next_after;
    }
    Ok(out)
}
