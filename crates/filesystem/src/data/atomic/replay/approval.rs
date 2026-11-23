//! Prepare bounded Files overwrites under journal admission.
use super::*;
use crate::data::read::block_receipt;
use std::ops::Range;

fn full_journal_block(offset: u64, input: &[u8]) -> Option<(&[u8; BLOCK_BYTES], u64)> {
    let end = offset.checked_add(BLOCK_BYTES as u64)?;
    if !offset.is_multiple_of(BLOCK_BYTES as u64) || end > i64::MAX as u64 {
        return None;
    }
    Some((input.try_into().ok()?, end))
}

fn eligible_inode(tx: &kv::ReadTransaction, attrs: &Attributes) -> Result<bool> {
    if attrs.kind != Kind::File || attrs.nlink == 0 {
        return Ok(false);
    }
    Ok(tx
        .open_table(TRUNCATES)
        .map_err(backend)?
        .get(attrs.inode)
        .map_err(backend)?
        .is_none())
}

fn eligible_overwrite(tx: &kv::ReadTransaction, attrs: &Attributes, end: u64) -> Result<bool> {
    if end > attrs.size {
        return Ok(false);
    }
    eligible_inode(tx, attrs)
}

fn reused_blocks(
    tx: &kv::ReadTransaction,
    pending: Option<&ApprovedView>,
    dataset: ::model::DatasetId,
    overwrites: &[JournalBlockEdit],
) -> Result<[Option<PreparedReceipt>; MAX_JOURNAL_OVERWRITES]> {
    let mut receipts = std::array::from_fn(|_| None);
    let mut blocks = None;
    for (receipt, overwrite) in receipts.iter_mut().zip(overwrites) {
        let retained = pending
            .into_iter()
            .flat_map(ApprovedView::iter)
            .filter(|entry| {
                let range = entry.range();
                entry.inode() == overwrite.inode
                    && range.start < overwrite.offset + BLOCK_BYTES as u64
                    && range.end > overwrite.offset
            })
            .try_fold(None, |previous, entry| {
                let current = entry.payload.reused_receipt()?;
                previous
                    .is_none_or(|previous| previous == current)
                    .then_some(Some(current))
            });
        let Some(retained) = retained else { continue };
        let table = match &mut blocks {
            Some(table) => table,
            slot => slot.insert(tx.open_table(BLOCKS).map_err(backend)?),
        };
        if let Some(current) = block_receipt(
            table,
            overwrite.inode,
            overwrite.offset / BLOCK_BYTES as u64,
        )? && overlay_length(&current, dataset)? == BLOCK_BYTES
            && retained.is_none_or(|retained| retained == &current)
        {
            *receipt = Some(current);
        }
    }
    Ok(receipts)
}

fn prepare_group_reuse(
    journal: &dyn JournalAccess,
    tx: kv::ReadTransaction,
    pending: Option<&ApprovedView>,
    dataset: ::model::DatasetId,
    overwrites: [JournalBlockEdit; MAX_JOURNAL_OVERWRITES],
    len: usize,
) -> Result<JournalGroupApproval> {
    let reuse = if journal.reuse_matching_blocks() && tx.native_snapshot().is_some() {
        let receipts = reused_blocks(&tx, pending, dataset, &overwrites[..len])?;
        if receipts.iter().any(Option::is_some) {
            Some((tx.into_snapshot().map_err(backend)?, receipts))
        } else {
            None
        }
    } else {
        None
    };
    Ok(JournalGroupApproval { overwrites, reuse })
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Wait for space in the online journal's projection, without reserving it.
    /// `None` means unavailable or disabled, and `Some(false)` means timed out.
    /// A successful wait still requires ordinary approval and authorization.
    pub fn wait_for_journal_capacity(
        &self,
        edits: usize,
        timeout: Duration,
    ) -> Result<Option<bool>> {
        if !(1..=MAX_JOURNAL_OVERWRITES).contains(&edits) {
            return Err(Error::Invalid);
        }
        match &self.journal {
            Some(journal) if !timeout.is_zero() => journal
                .wait_for_capacity(edits, timeout)
                .map_err(Error::from),
            _ => Ok(None),
        }
    }

    pub fn write_journal_group_checked(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
        mut check: impl FnMut(&Attributes) -> Result<()>,
    ) -> Result<Option<Vec<usize>>> {
        let Some(journal) = &self.journal else {
            return Ok(None);
        };
        if !(2..=MAX_JOURNAL_OVERWRITES).contains(&writes.len()) {
            return Ok(None);
        }
        let mut blocks = [&[0; BLOCK_BYTES]; MAX_JOURNAL_OVERWRITES];
        let mut end = 0;
        for (index, &(offset, input)) in writes.iter().enumerate() {
            let Some((block, block_end)) = full_journal_block(offset, input) else {
                return Ok(None);
            };
            if writes[..index].iter().any(|(prior, _)| *prior == offset) {
                return Ok(None);
            }
            end = end.max(block_end);
            blocks[index] = block;
        }
        let mut counts = Vec::new();
        journal
            .try_approve_group(&blocks[..writes.len()], &mut || {
                let (tx, pending) = self.capture_file_read()?;
                let (node, pending) = self.projected_node_at(&tx, inode, pending)?;
                check(&node.attrs)?;
                if !eligible_overwrite(&tx, &node.attrs, end)? {
                    return Ok(None);
                }
                node.attrs
                    .change
                    .checked_add(writes.len() as u64)
                    .ok_or(Error::Resource)?;
                counts
                    .try_reserve_exact(writes.len())
                    .map_err(|_| Error::Resource)?;
                counts.resize(writes.len(), BLOCK_BYTES);
                let mut prepared = [JournalBlockEdit {
                    kind: JournalEditKind::Overwrite,
                    inode,
                    generation: node.attrs.generation,
                    offset: 0,
                    predecessor_change: node.attrs.change,
                    timestamp: Time::now(),
                }; MAX_JOURNAL_OVERWRITES];
                for (index, (edit, (offset, _))) in prepared.iter_mut().zip(writes).enumerate() {
                    edit.offset = *offset;
                    edit.predecessor_change += index as u64;
                }
                prepare_group_reuse(
                    journal.as_ref(),
                    tx,
                    pending.as_ref(),
                    self.dataset,
                    prepared,
                    writes.len(),
                )
                .map(Some)
            })
            .map(|approved| approved.then_some(counts))
    }

    /// Authorize each distinct inode against one captured root and its pending approvals.
    /// The callback runs under journal admission and must avoid I/O and protocol locks.
    pub fn write_journal_group_across_inodes_checked(
        &self,
        writes: &[(u64, u64, &[u8])],
        mut check: impl FnMut(&Attributes) -> Result<()>,
    ) -> std::result::Result<Option<Vec<usize>>, PreparedGroupError> {
        let Some(journal) = &self.journal else {
            return Ok(None);
        };
        if !(2..=MAX_JOURNAL_OVERWRITES).contains(&writes.len()) {
            return Ok(None);
        }
        let mut blocks = [&[0; BLOCK_BYTES]; MAX_JOURNAL_OVERWRITES];
        for (index, &(inode, offset, input)) in writes.iter().enumerate() {
            let Some((block, _)) = full_journal_block(offset, input) else {
                return Ok(None);
            };
            if writes[..index]
                .iter()
                .any(|&(old_inode, old_offset, _)| (old_inode, old_offset) == (inode, offset))
            {
                return Ok(None);
            }
            blocks[index] = block;
        }
        let mut rejected = None;
        let mut counts = Vec::new();
        let approved = journal.try_approve_group(&blocks[..writes.len()], &mut || {
            let (tx, pending) = self.capture_file_read()?;
            let truncates = tx.open_table(TRUNCATES).map_err(backend)?;
            let mut prepared = [JournalBlockEdit {
                kind: JournalEditKind::Overwrite,
                inode: 0,
                generation: 0,
                offset: 0,
                predecessor_change: 0,
                timestamp: Time::now(),
            }; MAX_JOURNAL_OVERWRITES];
            for (index, &(inode, _, _)) in writes.iter().enumerate() {
                if writes[..index].iter().any(|&(prior, _, _)| prior == inode) {
                    continue;
                }
                let mut reject = |error| {
                    rejected = Some(inode);
                    error
                };
                let mut node = self.node_at(&tx, inode).map_err(|error| match error {
                    Error::NotFound | Error::Stale => reject(Error::Stale),
                    error => error,
                })?;
                crate::object::project_pending_node(&mut node, pending.as_ref())?;
                check(&node.attrs).map_err(&mut reject)?;
                if node.attrs.kind != Kind::File {
                    return Err(reject(Error::Invalid));
                }
                if node.attrs.nlink == 0 {
                    return Err(reject(Error::Stale));
                }
                if truncates.get(inode).map_err(backend)?.is_some() {
                    return Ok(None);
                }
                let mut change = node.attrs.change;
                for (edit, &(target, offset, _)) in prepared.iter_mut().zip(writes).skip(index) {
                    if target != inode {
                        continue;
                    }
                    if offset + BLOCK_BYTES as u64 > node.attrs.size {
                        return Ok(None);
                    }
                    edit.inode = inode;
                    edit.generation = node.attrs.generation;
                    edit.offset = offset;
                    edit.predecessor_change = change;
                    change = change
                        .checked_add(1)
                        .ok_or_else(|| reject(Error::Resource))?;
                }
            }
            counts
                .try_reserve_exact(writes.len())
                .map_err(|_| Error::Resource)?;
            counts.resize(writes.len(), BLOCK_BYTES);
            drop(truncates);
            prepare_group_reuse(
                journal.as_ref(),
                tx,
                pending.as_ref(),
                self.dataset,
                prepared,
                writes.len(),
            )
            .map(Some)
        });
        approved
            .map(|approved| approved.then_some(counts))
            .map_err(|error| match rejected {
                Some(inode) => PreparedGroupError::Rejected { inode, error },
                None => PreparedGroupError::Failed(error),
            })
    }

    /// The caller supplies the version it authorized under its protocol state lock.
    pub fn write_journal_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<Option<usize>> {
        let (Some(journal), Some((bytes, end))) =
            (&self.journal, full_journal_block(offset, input))
        else {
            return Ok(None);
        };
        journal
            .try_approve(bytes, &mut || {
                let (tx, pending) = self.capture_file_read()?;
                let (node, pending) = self.projected_node_at(&tx, inode, pending)?;
                node.check_version(generation, change)?;
                let kind = if end <= node.attrs.size {
                    JournalEditKind::Overwrite
                } else if offset == node.attrs.size {
                    JournalEditKind::AppendAtEof
                } else {
                    return Ok(None);
                };
                if !eligible_inode(&tx, &node.attrs)? {
                    return Ok(None);
                }
                let edit = JournalBlockEdit {
                    kind,
                    inode,
                    generation,
                    offset,
                    predecessor_change: change,
                    timestamp: Time::now(),
                };
                edit.validate(&node)?;
                let reuse = if kind == JournalEditKind::Overwrite
                    && journal.reuse_matching_blocks()
                    && tx.native_snapshot().is_some()
                {
                    let mut receipts = reused_blocks(
                        &tx,
                        pending.as_ref(),
                        self.dataset,
                        std::slice::from_ref(&edit),
                    )?;
                    if let Some(receipt) = receipts[0].take() {
                        Some((receipt, tx.into_snapshot().map_err(backend)?))
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok(Some(JournalApproval { edit, reuse }))
            })
            .map(|approved| approved.then_some(BLOCK_BYTES))
    }

    /// Describe an aligned write against the shared owner's captured read view.
    pub fn describe_approved_block(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        offset: u64,
        timestamp: Time,
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<JournalBlockEdit> {
        let end = offset
            .checked_add(BLOCK_BYTES as u64)
            .ok_or(Error::Invalid)?;
        let (node, write) =
            self.describe_write(snapshot, pending, inode, offset..end, timestamp, check)?;
        let kind = if end <= node.attrs.size {
            JournalEditKind::Overwrite
        } else if offset == node.attrs.size {
            JournalEditKind::AppendAtEof
        } else {
            return Err(Error::Invalid);
        };
        let edit = JournalBlockEdit {
            inode,
            generation: write.generation,
            offset,
            predecessor_change: write.predecessor_change,
            timestamp,
            kind,
        };
        edit.validate(&node)?;
        Ok(edit)
    }

    /// Authorize an exact byte range against the inode version selected for approval.
    pub fn describe_approved_write(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: Time,
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<ApprovedWrite> {
        let (node, edit) =
            self.describe_write(snapshot, pending, inode, range, timestamp, check)?;
        edit.validate(&node)?;
        Ok(edit)
    }

    fn describe_write(
        &self,
        snapshot: kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: Time,
        check: impl FnOnce(&Attributes) -> Result<()>,
    ) -> Result<(Node, ApprovedWrite)> {
        let bytes = range
            .end
            .checked_sub(range.start)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or(Error::Invalid)?;
        let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        check(&node.attrs)?;
        if !eligible_inode(&tx, &node.attrs)? {
            return Err(Error::Conflict);
        }
        let edit = ApprovedWrite {
            inode,
            generation: node.attrs.generation,
            offset: range.start,
            bytes,
            predecessor_change: node.attrs.change,
            timestamp,
        };
        Ok((node, edit))
    }

    /// Embedded offline owner only: the Pool gate excludes other writers until approval.
    pub fn describe_journal_overwrite(&self, inode: u64, offset: u64) -> Result<JournalBlockEdit> {
        let tx = self.database.begin_read().map_err(backend)?;
        let node = self.node_at(&tx, inode)?;
        if tx
            .open_table(TRUNCATES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        {
            return Err(Error::Conflict);
        }
        let write = JournalBlockEdit {
            kind: JournalEditKind::Overwrite,
            inode,
            offset,
            generation: node.attrs.generation,
            predecessor_change: node.attrs.change,
            timestamp: Time::now(),
        };
        write.validate(&node)?;
        Ok(write)
    }
}
