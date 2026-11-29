#![forbid(unsafe_code)]
//! Virtual POSIX metadata lookup, `readdir`, and `CowBranchOverlay` mutation isolation.

use super::keys;
use crate::branch::BranchOverlayView;
use contracts::{
    BlobPort, OperationAllocator,
    unified_view::{
        ProjectedChunkSpan, ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectionId,
        ProjectionMode, ProjectionRef, encode_receipt_span_bytes, validate_entry_name,
    },
};
use model::{CommittedObject, Error, OperationDecision, PreparedReceipt, Result};
use std::{io::Cursor, sync::Arc};
use volume::Store;

const MAX_SCAN: usize = volume::tree::MAX_SCAN;
const MAX_MERGED_SCAN: usize = 4096;

pub(super) fn load_inode(
    store: &Arc<Store>,
    record: &ProjectionRef,
    inode: u64,
) -> Result<ProjectedInode> {
    let key = keys::proj_inode_key(&record.projection_id, inode);
    let raw = match &record.mode {
        ProjectionMode::ReadOnly => store.snapshot()?.get(&key)?.map(|v| v.as_slice().to_vec()),
        ProjectionMode::CowBranchOverlay { branch_id } => {
            BranchOverlayView::open(Arc::clone(store), branch_id, None)?.get(&key)?
        }
    }
    .ok_or(Error::NotFound)?;
    keys::decode_inode(&raw)
}

pub(super) fn lookup_child(
    store: &Arc<Store>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
) -> Result<ProjectedInode> {
    validate_entry_name(name)?;
    let parent = load_inode(store, record, parent_inode)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("parent inode is not a directory"));
    }
    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    let child_bytes = match &record.mode {
        ProjectionMode::ReadOnly => store.snapshot()?.get(&dkey)?.map(|v| v.as_slice().to_vec()),
        ProjectionMode::CowBranchOverlay { branch_id } => {
            BranchOverlayView::open(Arc::clone(store), branch_id, None)?.get(&dkey)?
        }
    }
    .ok_or(Error::NotFound)?;
    let child_inode = decode_inode_id(&child_bytes)?;
    load_inode(store, record, child_inode)
}

pub(super) fn list_dir(
    store: &Arc<Store>,
    record: &ProjectionRef,
    dir_inode: u64,
) -> Result<Vec<ProjectedInode>> {
    let dir = load_inode(store, record, dir_inode)?;
    if dir.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("inode is not a directory"));
    }
    let prefix = keys::proj_dentry_prefix(&record.projection_id, dir_inode);
    let child_inodes = match &record.mode {
        ProjectionMode::ReadOnly => collect_dentries_readonly(store, &prefix)?,
        ProjectionMode::CowBranchOverlay { branch_id } => {
            let view = BranchOverlayView::open(Arc::clone(store), branch_id, None)?;
            collect_dentries_overlay(&view, &prefix)?
        }
    };
    let mut entries = Vec::with_capacity(child_inodes.len());
    for (_, child_id) in child_inodes {
        entries.push(load_inode(store, record, child_id)?);
    }
    Ok(entries)
}

pub(super) fn list_dir_page(
    store: &Arc<Store>,
    record: &ProjectionRef,
    dir_inode: u64,
    after: Option<&str>,
    limit: usize,
) -> Result<ProjectedDirPage> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "readdir_page limit must be positive",
        ));
    }
    let prefix = keys::proj_dentry_prefix(&record.projection_id, dir_inode);
    let after_key = after
        .map(|name| keys::proj_dentry_key(&record.projection_id, dir_inode, name))
        .transpose()?;
    match &record.mode {
        ProjectionMode::ReadOnly => {
            let snap = store.snapshot()?;
            let dir = load_inode_from_snap(&snap, &record.projection_id, dir_inode)?;
            if dir.kind != ProjectedInodeKind::Directory {
                return Err(Error::InvalidArgument("inode is not a directory"));
            }
            let (child_ids, eof) =
                collect_dentries_page_readonly(&snap, &prefix, after_key.as_deref(), limit)?;
            let mut entries = Vec::with_capacity(child_ids.len());
            for child_id in child_ids {
                entries.push(load_inode_from_snap(
                    &snap,
                    &record.projection_id,
                    child_id,
                )?);
            }
            Ok(ProjectedDirPage { entries, eof })
        }
        ProjectionMode::CowBranchOverlay { branch_id } => {
            let view = BranchOverlayView::open(Arc::clone(store), branch_id, None)?;
            let dir = load_inode_from_view(&view, &record.projection_id, dir_inode)?;
            if dir.kind != ProjectedInodeKind::Directory {
                return Err(Error::InvalidArgument("inode is not a directory"));
            }
            let (child_ids, eof) =
                collect_dentries_page_overlay(&view, &prefix, after_key.as_deref(), limit)?;
            let mut entries = Vec::with_capacity(child_ids.len());
            for child_id in child_ids {
                entries.push(load_inode_from_view(
                    &view,
                    &record.projection_id,
                    child_id,
                )?);
            }
            Ok(ProjectedDirPage { entries, eof })
        }
    }
}

fn load_inode_from_snap(
    snap: &volume::Snapshot,
    projection_id: &ProjectionId,
    inode: u64,
) -> Result<ProjectedInode> {
    let key = keys::proj_inode_key(projection_id, inode);
    let raw = snap.get(&key)?.ok_or(Error::NotFound)?;
    keys::decode_inode(raw.as_slice())
}

fn load_inode_from_view(
    view: &BranchOverlayView,
    projection_id: &ProjectionId,
    inode: u64,
) -> Result<ProjectedInode> {
    let key = keys::proj_inode_key(projection_id, inode);
    let raw = view.get(&key)?.ok_or(Error::NotFound)?;
    keys::decode_inode(&raw)
}

/// Borrowed backend dependencies for writing bytes into a projection overlay.
#[derive(Clone, Copy)]
pub(super) struct OverlayWriteContext<'a> {
    pub(super) store: &'a Arc<Store>,
    pub(super) blob: &'a dyn BlobPort,
    pub(super) allocator: &'a dyn OperationAllocator,
}

/// Source and destination directory/entry coordinates for an overlay rename.
#[derive(Clone, Copy)]
pub(super) struct OverlayRename<'a> {
    pub(super) src_parent: u64,
    pub(super) src_name: &'a str,
    pub(super) dst_parent: u64,
    pub(super) dst_name: &'a str,
}

pub(super) fn write_file_overlay(
    ctx: OverlayWriteContext<'_>,
    record: &ProjectionRef,
    inode_id: u64,
    offset: u64,
    data: &[u8],
    now_secs: u64,
) -> Result<u64> {
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(ctx.store), branch_id, None)?;
    let ikey = keys::proj_inode_key(&record.projection_id, inode_id);
    let raw = view.get(&ikey)?.ok_or(Error::NotFound)?;
    let mut inode = keys::decode_inode(&raw)?;
    if inode.kind != ProjectedInodeKind::File {
        return Err(Error::InvalidArgument("cannot write to directory inode"));
    }
    if data.is_empty() {
        return Ok(0);
    }
    let write_len = data.len() as u64;
    let write_end = offset
        .checked_add(write_len)
        .ok_or(Error::InvalidArgument("projected write offset overflow"))?;

    let receipt = prepare_and_commit_blob(ctx.blob, ctx.allocator, record, inode_id, data)?;
    let new_span = ProjectedChunkSpan::from_receipt(offset, write_len, &receipt);
    inode.spans = splice_spans(&inode.spans, new_span)?;
    inode.size_bytes = inode.size_bytes.max(write_end);
    inode.mtime_secs = now_secs;

    let encoded_inode = keys::encode_inode(&inode)?;
    let rkey =
        keys::proj_overlay_receipt_key(&record.projection_id, inode_id, receipt.operation_id.0);
    let rpayload = crate::branch::keys::encode_receipt_payload(&receipt, &[])?;
    view.write_batch(&[(&ikey, Some(&encoded_inode)), (&rkey, Some(&rpayload))])?;
    Ok(write_len)
}

pub(super) fn create_entry_overlay(
    store: &Arc<Store>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
    kind: ProjectedInodeKind,
    mode: u32,
    now_secs: u64,
) -> Result<ProjectedInode> {
    validate_entry_name(name)?;
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(store), branch_id, None)?;

    let parent_key = keys::proj_inode_key(&record.projection_id, parent_inode);
    let parent_raw = view.get(&parent_key)?.ok_or(Error::NotFound)?;
    let parent = keys::decode_inode(&parent_raw)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("parent inode is not a directory"));
    }

    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    if view.get(&dkey)?.is_some() {
        return Err(Error::Conflict(format!(
            "projected entry '{name}' already exists"
        )));
    }

    let nkey = keys::proj_next_inode_key(&record.projection_id);
    let next_raw = view
        .get(&nkey)?
        .ok_or_else(|| Error::Corruption("missing projection next_inode counter".into()))?;
    let new_inode_id = decode_inode_id(&next_raw)?;
    let next_after = new_inode_id
        .checked_add(1)
        .ok_or_else(|| Error::ResourceExhausted("projected inode space exhausted".into()))?;

    let full_path = join_child_path(&parent.full_path, name);
    let inode = ProjectedInode {
        inode: new_inode_id,
        parent_inode,
        name: name.to_owned(),
        full_path,
        kind,
        size_bytes: 0,
        mode,
        mtime_secs: now_secs,
        spans: Vec::new(),
    };

    let encoded_inode = keys::encode_inode(&inode)?;
    let id_bytes = new_inode_id.to_be_bytes();
    let next_bytes = next_after.to_be_bytes();
    let ikey = keys::proj_inode_key(&record.projection_id, new_inode_id);
    view.write_batch(&[
        (&ikey, Some(&encoded_inode)),
        (&dkey, Some(&id_bytes)),
        (&nkey, Some(&next_bytes)),
    ])?;
    Ok(inode)
}

pub(super) fn unlink_entry_overlay(
    store: &Arc<Store>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
) -> Result<()> {
    validate_entry_name(name)?;
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(store), branch_id, None)?;

    let parent_key = keys::proj_inode_key(&record.projection_id, parent_inode);
    let parent_raw = view.get(&parent_key)?.ok_or(Error::NotFound)?;
    let parent = keys::decode_inode(&parent_raw)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("parent inode is not a directory"));
    }

    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    let child_raw = view.get(&dkey)?.ok_or(Error::NotFound)?;
    let child_id = decode_inode_id(&child_raw)?;
    if child_id == 1 {
        return Err(Error::InvalidArgument("cannot unlink root inode"));
    }
    let ikey = keys::proj_inode_key(&record.projection_id, child_id);
    let child = keys::decode_inode(&view.get(&ikey)?.ok_or(Error::NotFound)?)?;
    if child.kind == ProjectedInodeKind::Directory {
        let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, child_id);
        if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
            return Err(Error::Conflict("directory is not empty".into()));
        }
    }

    let rprefix = keys::proj_overlay_receipt_prefix(&record.projection_id, child_id);
    let receipt_rows = collect_all_overlay_keys(&view, &rprefix)?;
    let mut ops: Vec<(&[u8], Option<&[u8]>)> = Vec::with_capacity(2 + receipt_rows.len());
    ops.push((&dkey, None));
    ops.push((&ikey, None));
    for rkey in &receipt_rows {
        ops.push((rkey.as_slice(), None));
    }
    view.write_batch(&ops)
}

pub(super) fn rename_entry_overlay(
    store: &Arc<Store>,
    record: &ProjectionRef,
    rename: OverlayRename<'_>,
    now_secs: u64,
) -> Result<()> {
    let OverlayRename {
        src_parent,
        src_name,
        dst_parent,
        dst_name,
    } = rename;
    validate_entry_name(src_name)?;
    validate_entry_name(dst_name)?;
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(store), branch_id, None)?;

    let src_parent_inode = keys::decode_inode(
        &view
            .get(&keys::proj_inode_key(&record.projection_id, src_parent))?
            .ok_or(Error::NotFound)?,
    )?;
    if src_parent_inode.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("source parent is not a directory"));
    }
    let dst_parent_inode = keys::decode_inode(
        &view
            .get(&keys::proj_inode_key(&record.projection_id, dst_parent))?
            .ok_or(Error::NotFound)?,
    )?;
    if dst_parent_inode.kind != ProjectedInodeKind::Directory {
        return Err(Error::InvalidArgument("target parent is not a directory"));
    }

    let src_dkey = keys::proj_dentry_key(&record.projection_id, src_parent, src_name)?;
    let src_id = decode_inode_id(&view.get(&src_dkey)?.ok_or(Error::NotFound)?)?;
    if src_parent == dst_parent && src_name == dst_name {
        return Ok(());
    }

    let src_ikey = keys::proj_inode_key(&record.projection_id, src_id);
    let mut src_inode = keys::decode_inode(&view.get(&src_ikey)?.ok_or(Error::NotFound)?)?;

    if src_inode.kind == ProjectedInodeKind::Directory
        && is_descendant_of(&view, &record.projection_id, dst_parent, src_id)?
    {
        return Err(Error::InvalidArgument(
            "cannot move directory into its own descendant",
        ));
    }

    let dst_dkey = keys::proj_dentry_key(&record.projection_id, dst_parent, dst_name)?;
    let mut replaced_ikey: Option<Vec<u8>> = None;
    let mut replaced_receipts: Vec<Vec<u8>> = Vec::new();
    if let Some(existing_raw) = view.get(&dst_dkey)? {
        let existing_id = decode_inode_id(&existing_raw)?;
        let existing_ikey = keys::proj_inode_key(&record.projection_id, existing_id);
        let existing = keys::decode_inode(&view.get(&existing_ikey)?.ok_or(Error::NotFound)?)?;
        if existing.kind != src_inode.kind {
            return Err(Error::InvalidArgument(
                "cannot replace entry of different file kind",
            ));
        }
        if existing.kind == ProjectedInodeKind::Directory {
            let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, existing_id);
            if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
                return Err(Error::Conflict("target directory is not empty".into()));
            }
        }
        replaced_receipts = collect_all_overlay_keys(
            &view,
            &keys::proj_overlay_receipt_prefix(&record.projection_id, existing_id),
        )?;
        replaced_ikey = Some(existing_ikey);
    }

    src_inode.parent_inode = dst_parent;
    src_inode.name = dst_name.to_owned();
    src_inode.full_path = join_child_path(&dst_parent_inode.full_path, dst_name);
    src_inode.mtime_secs = now_secs;

    let encoded_src = keys::encode_inode(&src_inode)?;
    let src_id_bytes = src_id.to_be_bytes();
    let mut ops: Vec<(&[u8], Option<&[u8]>)> = Vec::with_capacity(4 + replaced_receipts.len());
    ops.push((&src_dkey, None));
    ops.push((&dst_dkey, Some(&src_id_bytes)));
    ops.push((&src_ikey, Some(&encoded_src)));
    if let Some(ref rip) = replaced_ikey {
        ops.push((rip.as_slice(), None));
    }
    for rkey in &replaced_receipts {
        ops.push((rkey.as_slice(), None));
    }
    view.write_batch(&ops)
}

fn require_cow_branch(mode: &ProjectionMode) -> Result<&contracts::BranchId> {
    match mode {
        ProjectionMode::ReadOnly => Err(Error::Unauthorized),
        ProjectionMode::CowBranchOverlay { branch_id } => Ok(branch_id),
    }
}

fn prepare_and_commit_blob(
    blob: &dyn BlobPort,
    allocator: &dyn OperationAllocator,
    record: &ProjectionRef,
    inode_id: u64,
    data: &[u8],
) -> Result<PreparedReceipt> {
    let op_id = allocator.allocate_operation(crate::SYSTEM_DATASET)?;
    let mut cursor = Cursor::new(data);
    let receipt = blob.prepare(crate::SYSTEM_DATASET, op_id, &mut cursor)?;
    blob.apply_decision(&OperationDecision::Committed(CommittedObject {
        dataset_id: crate::SYSTEM_DATASET,
        key: format!("proj/{}/inode/{}", record.projection_id, inode_id),
        generation: 1,
        receipt: receipt.clone(),
    }))?;
    Ok(receipt)
}

/// Splice `new_span` into sorted non-overlapping `existing` spans, preserving untouched
/// prefix/suffix spans zero-copy via sub-receipt offsets.
pub(super) fn splice_spans(
    existing: &[ProjectedChunkSpan],
    new_span: ProjectedChunkSpan,
) -> Result<Vec<ProjectedChunkSpan>> {
    let w_start = new_span.logical_offset;
    let w_end = w_start
        .checked_add(new_span.length)
        .ok_or(Error::InvalidArgument("projected span offset overflow"))?;
    let mut out = Vec::with_capacity(existing.len() + 2);
    let mut inserted = false;

    for span in existing {
        let s_start = span.logical_offset;
        let s_end = s_start
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("existing projected span overflow".into()))?;
        if s_end <= w_start {
            out.push(span.clone());
            continue;
        }
        if s_start >= w_end {
            if !inserted {
                out.push(new_span.clone());
                inserted = true;
            }
            out.push(span.clone());
            continue;
        }
        if s_start < w_start {
            let (receipt, receipt_off) = span.decode_receipt()?;
            out.push(ProjectedChunkSpan {
                logical_offset: s_start,
                length: w_start - s_start,
                chunk_id: span.chunk_id,
                receipt_bytes: encode_receipt_span_bytes(&receipt, receipt_off),
            });
        }
        if !inserted {
            out.push(new_span.clone());
            inserted = true;
        }
        if s_end > w_end {
            let (receipt, receipt_off) = span.decode_receipt()?;
            let trim = w_end - s_start;
            out.push(ProjectedChunkSpan {
                logical_offset: w_end,
                length: s_end - w_end,
                chunk_id: span.chunk_id,
                receipt_bytes: encode_receipt_span_bytes(&receipt, receipt_off + trim),
            });
        }
    }
    if !inserted {
        out.push(new_span);
    }
    Ok(out)
}

fn collect_dentries_page_readonly(
    snap: &volume::Snapshot,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<u64>, bool)> {
    let mut child_ids = Vec::with_capacity(limit.min(MAX_SCAN));
    let mut cursor: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
    loop {
        let want = (limit - child_ids.len()).min(MAX_SCAN);
        let page = snap.scan_prefix(prefix, cursor.as_deref(), want)?;
        if page.entries.is_empty() {
            return Ok((child_ids, true));
        }
        for (key, value) in &page.entries {
            if !key.starts_with(prefix) {
                return Ok((child_ids, true));
            }
            child_ids.push(decode_inode_id(value)?);
        }
        if child_ids.len() >= limit {
            return Ok((child_ids, page.next_cursor.is_none()));
        }
        let Some(ref next) = page.next_cursor else {
            return Ok((child_ids, true));
        };
        cursor = Some(next.clone());
    }
}

fn collect_dentries_page_overlay(
    view: &BranchOverlayView,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<u64>, bool)> {
    let mut child_ids = Vec::with_capacity(limit.min(MAX_MERGED_SCAN));
    let mut after: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
    loop {
        let remaining = limit - child_ids.len();
        let want = remaining.saturating_add(1).min(MAX_MERGED_SCAN);
        let rows = view.scan_merged(prefix, after.as_deref(), want)?;
        if rows.is_empty() {
            return Ok((child_ids, true));
        }
        let row_count = rows.len();
        let take_count = row_count.min(remaining);
        for (key, value) in rows.iter().take(take_count) {
            if !key.starts_with(prefix) {
                return Ok((child_ids, true));
            }
            child_ids.push(decode_inode_id(value)?);
        }
        if child_ids.len() >= limit {
            if row_count > remaining {
                return Ok((child_ids, !rows[remaining].0.starts_with(prefix)));
            }
            if row_count < want {
                return Ok((child_ids, true));
            }
            let probe_after = rows.last().map(|(k, _)| k.as_slice());
            let probe = view.scan_merged(prefix, probe_after, 1)?;
            let eof = probe.first().is_none_or(|(k, _)| !k.starts_with(prefix));
            return Ok((child_ids, eof));
        }
        if row_count < want {
            return Ok((child_ids, true));
        }
        after = rows.last().map(|(k, _)| k.clone());
    }
}

fn collect_dentries_readonly(store: &Store, prefix: &[u8]) -> Result<Vec<(String, u64)>> {
    let snap = store.snapshot()?;
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(prefix, cursor.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, value) in &page.entries {
            if !key.starts_with(prefix) {
                return Ok(out);
            }
            let name = keys::decode_dentry_name(key, prefix)?.to_owned();
            out.push((name, decode_inode_id(value)?));
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(out)
}

fn collect_dentries_overlay(view: &BranchOverlayView, prefix: &[u8]) -> Result<Vec<(String, u64)>> {
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let rows = view.scan_merged(prefix, after.as_deref(), MAX_MERGED_SCAN)?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        if let Some((last_key, _)) = rows.last() {
            after = Some(last_key.clone());
        }
        for (key, value) in rows {
            if !key.starts_with(prefix) {
                return Ok(out);
            }
            let name = keys::decode_dentry_name(&key, prefix)?.to_owned();
            out.push((name, decode_inode_id(&value)?));
        }
        if count < MAX_MERGED_SCAN {
            break;
        }
    }
    Ok(out)
}

fn collect_all_overlay_keys(view: &BranchOverlayView, prefix: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let rows = view.scan_merged(prefix, after.as_deref(), MAX_MERGED_SCAN)?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        if let Some((last_key, _)) = rows.last() {
            after = Some(last_key.clone());
        }
        for (key, _) in rows {
            if !key.starts_with(prefix) {
                return Ok(out);
            }
            out.push(key);
        }
        if count < MAX_MERGED_SCAN {
            break;
        }
    }
    Ok(out)
}

fn is_descendant_of(
    view: &BranchOverlayView,
    projection_id: &contracts::ProjectionId,
    mut current: u64,
    ancestor: u64,
) -> Result<bool> {
    for _ in 0..4096 {
        if current == ancestor {
            return Ok(true);
        }
        if current <= 1 {
            return Ok(false);
        }
        let raw = view
            .get(&keys::proj_inode_key(projection_id, current))?
            .ok_or(Error::NotFound)?;
        let inode = keys::decode_inode(&raw)?;
        if inode.parent_inode == current {
            return Ok(false);
        }
        current = inode.parent_inode;
    }
    Err(Error::Corruption(
        "projected directory hierarchy cycle".into(),
    ))
}

fn decode_inode_id(bytes: &[u8]) -> Result<u64> {
    model::binary::read_u64_be(bytes)
        .map_err(|_| Error::Corruption("invalid projected inode id".into()))
}

fn join_child_path(parent_path: &str, name: &str) -> String {
    if parent_path == "/" {
        format!("/{name}")
    } else {
        format!("{parent_path}/{name}")
    }
}
