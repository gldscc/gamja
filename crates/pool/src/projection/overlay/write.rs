#![forbid(unsafe_code)]
//! `CowBranchOverlay` mutation operations (`write`, `create`/`mkdir`, `unlink`, `rename`)
//! and zero-copy span splicing.
//!
//! Every mutation runs its lookups, ID allocation and span read-modify-write inside the branch's
//! canonical [`BranchOverlayView::begin_mutation`] section and publishes before leaving it, so
//! independent `ProjectionStore` handles of the same projection never act on stale decisions.

use super::{MAX_MERGED_SCAN, decode_inode_id};
use crate::{
    branch::{BranchOverlayView, OverlayMutation},
    projection::keys,
};
use contracts::{
    BlobPort, OperationAllocator,
    files::FilesError,
    storage::KvDurabilityPort,
    unified_view::{
        ProjectedChunkSpan, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
        ProjectionRef, encode_receipt_span_bytes, validate_entry_name,
    },
};
use model::{CommittedObject, Error, OperationDecision, PreparedReceipt, Result};
use std::{
    collections::{BTreeSet, HashSet},
    io::Cursor,
    sync::Arc,
};
use volume::Store;

/// Borrowed store and durability dependencies for projection overlay metadata mutations.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayStoreContext<'a> {
    pub(in crate::projection) store: &'a Arc<Store>,
    pub(in crate::projection) durability: &'a Arc<dyn KvDurabilityPort>,
}

/// Borrowed backend dependencies for writing bytes into a projection overlay.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayWriteContext<'a> {
    pub(in crate::projection) store: &'a Arc<Store>,
    pub(in crate::projection) durability: &'a Arc<dyn KvDurabilityPort>,
    pub(in crate::projection) blob: &'a dyn BlobPort,
    pub(in crate::projection) allocator: &'a dyn OperationAllocator,
}

/// Source and destination directory/entry coordinates for an overlay rename.
#[derive(Clone, Copy)]
pub(in crate::projection) struct OverlayRename<'a> {
    pub(in crate::projection) src_parent: u64,
    pub(in crate::projection) src_name: &'a str,
    pub(in crate::projection) dst_parent: u64,
    pub(in crate::projection) dst_name: &'a str,
}

pub(in crate::projection) fn write_file_overlay(
    ctx: OverlayWriteContext<'_>,
    record: &ProjectionRef,
    inode_id: u64,
    offset: u64,
    data: &[u8],
    now_secs: u64,
) -> Result<u64> {
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(ctx.store), branch_id, None)?
        .with_bridge(Arc::clone(ctx.durability));
    let mutation = view.begin_mutation();
    let ikey = keys::proj_inode_key(&record.projection_id, inode_id);
    let raw = view.get(&ikey)?.ok_or(Error::NotFound)?;
    let mut inode = keys::decode_inode(&raw)?;
    if inode.kind != ProjectedInodeKind::File {
        return Err(FilesError::IsDirectory.into());
    }
    if data.is_empty() {
        return Ok(0);
    }
    let write_len = data.len() as u64;
    let write_end = offset.checked_add(write_len).ok_or(Error::InvalidArgument(
        "projected write offset overflow".into(),
    ))?;

    let receipt = prepare_and_commit_blob(ctx.blob, ctx.allocator, record, inode_id, data)?;
    let new_span = ProjectedChunkSpan::from_receipt(offset, write_len, &receipt);
    let new_spans = splice_spans(&inode.spans, new_span)?;
    let retired_receipts = collect_superseded_overlay_receipts(
        &view,
        &record.projection_id,
        inode_id,
        &inode.spans,
        &new_spans,
    )?;
    inode.spans = new_spans;
    inode.size_bytes = inode.size_bytes.max(write_end);
    inode.mtime_secs = now_secs;

    let encoded_inode = keys::encode_inode(&inode)?;
    let rkey =
        keys::proj_overlay_receipt_key(&record.projection_id, inode_id, receipt.operation_id.0);
    let rpayload = crate::branch::keys::encode_receipt_payload(&receipt, &[])?;
    let max_batch = mutation.max_batch_user_keys()?;
    let inline_count = retired_receipts.len().min(max_batch.saturating_sub(2));
    let mut ops: Vec<(&[u8], Option<&[u8]>)> = Vec::with_capacity(2 + inline_count);
    ops.push((&ikey, Some(&encoded_inode)));
    ops.push((&rkey, Some(&rpayload)));
    for retired in &retired_receipts[..inline_count] {
        ops.push((retired.as_slice(), None));
    }
    mutation.write_batch(&ops)?;
    if inline_count < retired_receipts.len() {
        retire_overlay_receipt_keys(&mutation, &retired_receipts[inline_count..], max_batch)?;
    }
    Ok(write_len)
}

pub(in crate::projection) fn create_entry_overlay(
    ctx: OverlayStoreContext<'_>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
    kind: ProjectedInodeKind,
    mode: u32,
    now_secs: u64,
) -> Result<ProjectedInode> {
    validate_entry_name(name)?;
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(ctx.store), branch_id, None)?
        .with_bridge(Arc::clone(ctx.durability));
    let mutation = view.begin_mutation();
    let parent = load_dir_inode(&view, &record.projection_id, parent_inode)?;

    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    if view.get(&dkey)?.is_some() {
        return Err(FilesError::Exists.into());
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
    mutation.write_batch(&[
        (&ikey, Some(&encoded_inode)),
        (&dkey, Some(&id_bytes)),
        (&nkey, Some(&next_bytes)),
    ])?;
    Ok(inode)
}

pub(in crate::projection) fn unlink_entry_overlay(
    ctx: OverlayStoreContext<'_>,
    record: &ProjectionRef,
    parent_inode: u64,
    name: &str,
) -> Result<()> {
    validate_entry_name(name)?;
    let branch_id = require_cow_branch(&record.mode)?;
    let view = BranchOverlayView::open(Arc::clone(ctx.store), branch_id, None)?
        .with_bridge(Arc::clone(ctx.durability));
    let mutation = view.begin_mutation();
    load_dir_inode(&view, &record.projection_id, parent_inode)?;

    let dkey = keys::proj_dentry_key(&record.projection_id, parent_inode, name)?;
    let child_raw = view.get(&dkey)?.ok_or(Error::NotFound)?;
    let child_id = decode_inode_id(&child_raw)?;
    if child_id == 1 {
        return Err(Error::InvalidArgument("cannot unlink root inode".into()));
    }
    let ikey = keys::proj_inode_key(&record.projection_id, child_id);
    let child = keys::decode_inode(&view.get(&ikey)?.ok_or(Error::NotFound)?)?;
    if child.kind == ProjectedInodeKind::Directory {
        let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, child_id);
        if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
            return Err(FilesError::NotEmpty.into());
        }
    }

    let max_batch = mutation.max_batch_user_keys()?;
    let rprefix = keys::proj_overlay_receipt_prefix(&record.projection_id, child_id);
    let (receipt_rows, maybe_more) =
        scan_overlay_receipt_batch(&view, &rprefix, max_batch.saturating_sub(2))?;
    let mut ops: Vec<(&[u8], Option<&[u8]>)> = Vec::with_capacity(2 + receipt_rows.len());
    ops.push((&dkey, None));
    ops.push((&ikey, None));
    for rkey in &receipt_rows {
        ops.push((rkey.as_slice(), None));
    }
    mutation.write_batch(&ops)?;
    if maybe_more {
        retire_overlay_receipt_prefix(&view, &mutation, &rprefix, max_batch)?;
    }
    Ok(())
}

pub(in crate::projection) fn rename_entry_overlay(
    ctx: OverlayStoreContext<'_>,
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
    let view = BranchOverlayView::open(Arc::clone(ctx.store), branch_id, None)?
        .with_bridge(Arc::clone(ctx.durability));
    let mutation = view.begin_mutation();

    load_dir_inode(&view, &record.projection_id, src_parent)?;
    let dst_parent_inode = load_dir_inode(&view, &record.projection_id, dst_parent)?;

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
            "cannot move directory into its own descendant".into(),
        ));
    }

    let max_batch = mutation.max_batch_user_keys()?;
    let dst_dkey = keys::proj_dentry_key(&record.projection_id, dst_parent, dst_name)?;
    let mut replaced_ikey: Option<Vec<u8>> = None;
    let mut replaced_receipt_prefix: Option<Vec<u8>> = None;
    let mut replaced_receipts: Vec<Vec<u8>> = Vec::new();
    let mut maybe_more_receipts = false;
    if let Some(existing_raw) = view.get(&dst_dkey)? {
        let existing_id = decode_inode_id(&existing_raw)?;
        let existing_ikey = keys::proj_inode_key(&record.projection_id, existing_id);
        let existing = keys::decode_inode(&view.get(&existing_ikey)?.ok_or(Error::NotFound)?)?;
        match (src_inode.kind, existing.kind) {
            // rename(2): a non-directory cannot replace a directory (EISDIR) and a
            // directory cannot replace a non-directory (ENOTDIR).
            (ProjectedInodeKind::File, ProjectedInodeKind::Directory) => {
                return Err(FilesError::IsDirectory.into());
            }
            (ProjectedInodeKind::Directory, ProjectedInodeKind::File) => {
                return Err(FilesError::NotDirectory.into());
            }
            _ => {}
        }
        if existing.kind == ProjectedInodeKind::Directory {
            let dir_prefix = keys::proj_dentry_prefix(&record.projection_id, existing_id);
            if !view.scan_merged(&dir_prefix, None, 1)?.is_empty() {
                return Err(FilesError::NotEmpty.into());
            }
        }
        let rprefix = keys::proj_overlay_receipt_prefix(&record.projection_id, existing_id);
        let (inline_receipts, maybe_more) =
            scan_overlay_receipt_batch(&view, &rprefix, max_batch.saturating_sub(4))?;
        replaced_receipts = inline_receipts;
        maybe_more_receipts = maybe_more;
        replaced_receipt_prefix = Some(rprefix);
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
    mutation.write_batch(&ops)?;
    if maybe_more_receipts && let Some(ref rprefix) = replaced_receipt_prefix {
        retire_overlay_receipt_prefix(&view, &mutation, rprefix, max_batch)?;
    }
    Ok(())
}

fn require_cow_branch(mode: &ProjectionMode) -> Result<&contracts::BranchId> {
    match mode {
        ProjectionMode::ReadOnly => Err(Error::Unauthorized),
        ProjectionMode::CowBranchOverlay { branch_id } => Ok(branch_id),
    }
}

fn load_dir_inode(
    view: &BranchOverlayView,
    projection_id: &ProjectionId,
    inode_id: u64,
) -> Result<ProjectedInode> {
    let raw = view
        .get(&keys::proj_inode_key(projection_id, inode_id))?
        .ok_or(Error::NotFound)?;
    let inode = keys::decode_inode(&raw)?;
    if inode.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    Ok(inode)
}

fn prepare_and_commit_blob(
    blob: &dyn BlobPort,
    allocator: &dyn OperationAllocator,
    record: &ProjectionRef,
    inode_id: u64,
    data: &[u8],
) -> Result<PreparedReceipt> {
    let op_id = allocator.allocate_operation(model::DatasetId::SYSTEM)?;
    let mut cursor = Cursor::new(data);
    let receipt = blob.prepare(model::DatasetId::SYSTEM, op_id, &mut cursor)?;
    blob.apply_decision(&OperationDecision::Committed(CommittedObject {
        dataset_id: model::DatasetId::SYSTEM,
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
        .ok_or(Error::InvalidArgument(
            "projected span offset overflow".into(),
        ))?;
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

fn collect_superseded_overlay_receipts(
    view: &BranchOverlayView,
    projection_id: &ProjectionId,
    inode_id: u64,
    old_spans: &[ProjectedChunkSpan],
    new_spans: &[ProjectedChunkSpan],
) -> Result<Vec<Vec<u8>>> {
    let mut live_overlay_ops = HashSet::with_capacity(new_spans.len());
    for span in new_spans {
        let (receipt, _) = span.decode_receipt()?;
        if receipt.dataset_id == model::DatasetId::SYSTEM {
            live_overlay_ops.insert(receipt.operation_id.0);
        }
    }
    let mut superseded_ops = BTreeSet::new();
    for span in old_spans {
        let (receipt, _) = span.decode_receipt()?;
        if receipt.dataset_id == model::DatasetId::SYSTEM
            && !live_overlay_ops.contains(&receipt.operation_id.0)
        {
            superseded_ops.insert(receipt.operation_id.0);
        }
    }
    let mut retired = Vec::with_capacity(superseded_ops.len());
    for op_id in superseded_ops {
        let rkey = keys::proj_overlay_receipt_key(projection_id, inode_id, op_id);
        if view.get(&rkey)?.is_some() {
            retired.push(rkey);
        }
    }
    Ok(retired)
}

fn scan_overlay_receipt_batch(
    view: &BranchOverlayView,
    prefix: &[u8],
    limit: usize,
) -> Result<(Vec<Vec<u8>>, bool)> {
    let page_limit = limit.min(MAX_MERGED_SCAN);
    if page_limit == 0 {
        return Ok((Vec::new(), true));
    }
    let rows = view.scan_merged(prefix, None, page_limit)?;
    let keys: Vec<Vec<u8>> = rows
        .into_iter()
        .take_while(|(key, _)| key.starts_with(prefix))
        .map(|(key, _)| key)
        .collect();
    let maybe_more = keys.len() == page_limit;
    Ok((keys, maybe_more))
}

fn retire_overlay_receipt_keys(
    mutation: &OverlayMutation<'_>,
    receipt_keys: &[Vec<u8>],
    max_batch: usize,
) -> Result<()> {
    let chunk_size = max_batch.max(1);
    for chunk in receipt_keys.chunks(chunk_size) {
        let ops: Vec<(&[u8], Option<&[u8]>)> =
            chunk.iter().map(|key| (key.as_slice(), None)).collect();
        mutation.write_batch(&ops)?;
    }
    Ok(())
}

fn retire_overlay_receipt_prefix(
    view: &BranchOverlayView,
    mutation: &OverlayMutation<'_>,
    prefix: &[u8],
    max_batch: usize,
) -> Result<()> {
    let page_limit = max_batch.clamp(1, MAX_MERGED_SCAN);
    loop {
        let (keys, _) = scan_overlay_receipt_batch(view, prefix, page_limit)?;
        if keys.is_empty() {
            return Ok(());
        }
        let ops: Vec<(&[u8], Option<&[u8]>)> =
            keys.iter().map(|key| (key.as_slice(), None)).collect();
        mutation.write_batch(&ops)?;
    }
}

fn is_descendant_of(
    view: &BranchOverlayView,
    projection_id: &ProjectionId,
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

fn join_child_path(parent_path: &str, name: &str) -> String {
    if parent_path == "/" {
        format!("/{name}")
    } else {
        format!("{parent_path}/{name}")
    }
}

#[cfg(test)]
#[path = "write_tests.rs"]
mod tests;
