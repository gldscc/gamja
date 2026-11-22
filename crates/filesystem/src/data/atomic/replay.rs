//! The typed Files part of an already-approved journal checkpoint.
use super::*;
use crate::directory::common::{advance_live_epoch, put_node};
use ::model::PreparedReceipt;
use std::{
    sync::{Arc, RwLockReadGuard},
    time::Duration,
};

mod approval;
#[cfg(test)]
mod tests;

/// One admitted journal block and its immutable payload, held until its read body drops.
#[derive(Clone)]
pub struct ApprovedBlockEdit {
    pub edit: JournalBlockEdit,
    pub payload: Arc<dyn ApprovedPayload>,
}

/// The edits in one approval record, in approval order.
pub type ApprovedBatch = Arc<[ApprovedBlockEdit]>;
pub const MAX_JOURNAL_OVERWRITES: usize = 4;

/// References to the approval records newer than the captured root's cut, in approval order.
#[derive(Clone)]
pub struct ApprovedView {
    batches: [Option<ApprovedBatch>; MAX_JOURNAL_OVERWRITES],
}

impl ApprovedView {
    pub fn new(batches: [Option<ApprovedBatch>; MAX_JOURNAL_OVERWRITES]) -> Option<Self> {
        batches
            .iter()
            .flatten()
            .any(|batch| !batch.is_empty())
            .then_some(Self { batches })
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &ApprovedBlockEdit> {
        self.batches.iter().flatten().flat_map(|batch| batch.iter())
    }
}

pub trait ApprovedPayload: Send + Sync {
    fn read(&self, snapshot: &kv::Snapshot, output: &mut [u8; BLOCK_BYTES]) -> ::model::Result<()>;

    /// A proof that retains this exact durable block receipt.
    fn reused_receipt(&self) -> Option<&PreparedReceipt> {
        None
    }
}

pub struct JournalApproval {
    pub edit: JournalBlockEdit,
    pub reuse: Option<(PreparedReceipt, kv::Snapshot)>,
}

pub struct JournalGroupApproval {
    pub overwrites: [JournalBlockEdit; MAX_JOURNAL_OVERWRITES],
    pub reuse: Option<(
        kv::Snapshot,
        [Option<PreparedReceipt>; MAX_JOURNAL_OVERWRITES],
    )>,
}

pub trait JournalAccess: Send + Sync {
    fn capture(&self) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)>;
    fn admit_cow(&self) -> ::model::Result<RwLockReadGuard<'_, ()>>;
    /// The online journal's maximum group of complete overwrite blocks.
    fn max_group_blocks(&self) -> Option<usize> {
        None
    }
    fn wait_for_capacity(
        &self,
        _edits: usize,
        _timeout: Duration,
    ) -> ::model::Result<Option<bool>> {
        Ok(None)
    }
    fn try_approve(
        &self,
        bytes: &[u8; BLOCK_BYTES],
        prepare: &mut dyn FnMut() -> Result<Option<JournalApproval>>,
    ) -> Result<bool>;
    fn reuse_matching_blocks(&self) -> bool {
        false
    }
    fn try_approve_group(
        &self,
        blocks: &[&[u8; BLOCK_BYTES]],
        prepare: &mut dyn FnMut() -> Result<Option<JournalGroupApproval>>,
    ) -> Result<bool>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEditKind {
    Overwrite,
    AppendAtEof,
}

/// A complete aligned block and the inode version on which approval is based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalBlockEdit {
    pub inode: u64,
    pub generation: u64,
    pub offset: u64,
    pub predecessor_change: u64,
    pub timestamp: Time,
    pub kind: JournalEditKind,
}

impl JournalBlockEdit {
    fn validate(self, node: &Node) -> Result<u64> {
        if self.inode != node.attrs.inode
            || self.generation != node.attrs.generation
            || self.predecessor_change != node.attrs.change
        {
            return Err(Error::Stale);
        }
        let end = self
            .offset
            .checked_add(BLOCK_BYTES as u64)
            .filter(|&end| end <= i64::MAX as u64)
            .ok_or(Error::Invalid)?;
        let valid_position = match self.kind {
            JournalEditKind::Overwrite => end <= node.attrs.size,
            JournalEditKind::AppendAtEof => self.offset == node.attrs.size,
        };
        if node.attrs.kind != Kind::File
            || node.attrs.nlink == 0
            || node.attrs.change == u64::MAX
            || self.timestamp.nanos >= 1_000_000_000
            || !self.offset.is_multiple_of(BLOCK_BYTES as u64)
            || !valid_position
        {
            return Err(Error::Invalid);
        }
        Ok(end)
    }

    /// Apply the approved state to a local inode version and return its block number.
    pub(crate) fn project(self, node: &mut Node) -> Result<u64> {
        let end = self.validate(node)?;
        if self.kind == JournalEditKind::AppendAtEof {
            node.attrs.size = end;
        }
        node.attrs.change += 1;
        node.data_change = node.attrs.change;
        node.attrs.mtime = self.timestamp;
        node.attrs.ctime = self.timestamp;
        Ok(self.offset / BLOCK_BYTES as u64)
    }
}

/// Only the last approval for a block needs a receipt in the next root.
pub fn journal_edit_survives(writes: &[(JournalBlockEdit, PreparedReceipt)], index: usize) -> bool {
    let Some((write, _)) = writes.get(index) else {
        return false;
    };
    !writes[index + 1..]
        .iter()
        .any(|(later, _)| later.inode == write.inode && later.offset == write.offset)
}

/// A block receipt remains unchanged until the last edit for that block is staged.
fn needs_reused_receipt_check(
    writes: &[(JournalBlockEdit, PreparedReceipt)],
    reuse: &[bool],
    index: usize,
) -> bool {
    if !reuse.get(index).copied().unwrap_or(false) {
        return false;
    }
    let (edit, receipt) = &writes[index];
    !writes[..index]
        .iter()
        .zip(reuse)
        .any(|((prior, saved), reused)| {
            *reused && prior.inode == edit.inode && prior.offset == edit.offset && saved == receipt
        })
}

// A bounded replay block keeps one projected node for each participating inode.
fn inode_slot(chunk: &[(JournalBlockEdit, PreparedReceipt)], index: usize) -> usize {
    let inode = chunk[index].0.inode;
    chunk[..index]
        .iter()
        .position(|(edit, _)| edit.inode == inode)
        .unwrap_or(index)
}

pub struct PreparedJournalReplay<'a> {
    stamp: kv::NativeReadStamp<'a>,
    writes: &'a [(JournalBlockEdit, PreparedReceipt)],
    nodes: [Option<PreparedInode<'a>>; MAX_JOURNAL_OVERWRITES],
}

#[derive(Clone, Copy, Default)]
pub struct JournalReplayReuse {
    pub inodes: bool,
    pub rows: usize,
}

struct PreparedInode<'a> {
    node: Node,
    row: kv::NativeRowStamp<'a, u64, &'static [u8]>,
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Resolve the base inodes and their visibility before joining a shared writer.
    /// A missing hint leaves authoritative replay on the usual writer path.
    pub fn prepare_journal_replay<'a>(
        &'a self,
        writes: &'a [(JournalBlockEdit, PreparedReceipt)],
    ) -> Option<PreparedJournalReplay<'a>> {
        if writes.is_empty() || writes.len() > MAX_JOURNAL_OVERWRITES || !self.database.is_native()
        {
            return None;
        }
        let read = self.database.begin_read().ok()?;
        let stamp = self
            .database
            .native_read_stamp(&read, std::mem::size_of::<PreparedJournalReplay<'_>>())?;
        let truncates = read.open_table(TRUNCATES).ok()?;
        let table = read.open_table(NODES).ok()?;
        let mut nodes = std::array::from_fn(|_| None);
        for (index, (edit, _)) in writes.iter().enumerate() {
            if inode_slot(writes, index) != index {
                continue;
            }
            let (node, row) = self
                .node_at_with(&read, edit.inode, || {
                    let (value, row) = table
                        .get_stamped(edit.inode, &stamp)
                        .map_err(backend)?
                        .ok_or(Error::Stale)?;
                    Ok((decode_node(value.value())?, row))
                })
                .ok()?;
            if node.attrs.kind != Kind::File
                || !node.target.is_empty()
                || truncates.get(edit.inode).ok()?.is_some()
            {
                return None;
            }
            nodes[index] = Some(PreparedInode { node, row });
        }
        Some(PreparedJournalReplay {
            stamp,
            writes,
            nodes,
        })
    }

    /// Bind an already-admitted Pool writer to this Files namespace.
    pub fn adopt_journal_checkpoint<'tx>(
        &self,
        tx: kv::NativeTransaction<'tx>,
    ) -> Result<kv::WriteTransaction<'tx>> {
        self.database.adopt_native_write(tx).map_err(backend)
    }

    /// Conservative operation and byte charges for typed Files staging in a shared writer.
    /// Blob preparation and the journal cursor have separate budgets.
    pub fn journal_checkpoint_cost(
        &self,
        writes: &[(JournalBlockEdit, PreparedReceipt)],
        reuse: &[bool],
    ) -> Result<(usize, usize)> {
        if writes.is_empty() {
            return Ok((0, 0));
        }
        let db = &self.database;
        let inode_key = size_of::<u64>();
        let (nodes, node) = db
            .native_checked_insert_cost(NODES, inode_key, MAX_NODE_BYTES)
            .map_err(backend)?;
        let (system, epoch) = db
            .native_checked_insert_cost(SYSTEM, "live_epoch".len(), size_of::<u64>())
            .map_err(backend)?;
        let (blocks, block) = db
            .native_checked_insert_cost(BLOCKS, block_key(0, 0).len(), RECEIPT_BYTES)
            .map_err(backend)?;
        let (_, block_read) = db
            .native_lookup_cost(BLOCKS, block_key(0, 0).len())
            .map_err(backend)?;
        let (stages, stage) = db.native_lookup_cost(STAGES, inode_key).map_err(backend)?;
        let (truncates, truncate) = db
            .native_lookup_cost(TRUNCATES, inode_key)
            .map_err(backend)?;
        let (owners, owner) = db
            .native_lookup_cost(TREE_OWNERS, inode_key)
            .map_err(backend)?;
        let (tree_stages, tree_stage) = db
            .native_lookup_cost(TREE_STAGES, inode_key)
            .map_err(backend)?;
        let mut cost = nodes + system + blocks + stages + truncates + owners + tree_stages + epoch;
        // Visibility checks look at both inode and parent owners and may open a tree stage.
        let inode = node + stage + truncate + owner + owner + tree_stage;
        for chunk in writes.chunks(MAX_JOURNAL_OVERWRITES) {
            for index in 0..chunk.len() {
                if inode_slot(chunk, index) == index {
                    cost = cost + inode;
                }
            }
        }
        for index in 0..writes.len() {
            if needs_reused_receipt_check(writes, reuse, index) {
                cost = cost + block_read;
            } else if !reuse.get(index).copied().unwrap_or(false)
                && journal_edit_survives(writes, index)
            {
                cost = cost + block;
            }
        }
        Ok((cost.operations, cost.bytes))
    }

    /// Replay the ordered writes and their journal cursor in one typed Files transaction.
    /// The materializer returns receipts only for writes surviving in this root, in approval order.
    pub fn replay_journal_edits(
        &self,
        writes: &[(JournalBlockEdit, PreparedReceipt)],
        reuse: &[bool],
        prepared: Option<&PreparedJournalReplay<'_>>,
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<Vec<PreparedReceipt>>,
        cut: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<()>,
    ) -> Result<JournalReplayReuse> {
        let tx = self.database.begin_write().map_err(backend)?;
        let receipts = prepare(&tx)?;
        let reused = self.stage_journal_edits(&tx, writes, receipts, reuse, prepared)?;
        cut(&tx)?;
        tx.commit().map_err(uncertain)?;
        Ok(reused)
    }

    /// Stage accepted edits in a transaction for this Files namespace.
    /// The caller must abort the transaction on error.
    pub fn stage_journal_edits(
        &self,
        tx: &kv::WriteTransaction<'_>,
        writes: &[(JournalBlockEdit, PreparedReceipt)],
        receipts: Vec<PreparedReceipt>,
        reuse: &[bool],
        prepared: Option<&PreparedJournalReplay<'_>>,
    ) -> Result<JournalReplayReuse> {
        if !reuse.is_empty() && reuse.len() != writes.len() {
            return Err(corrupt("Files journal reuse count differs"));
        }
        let mut receipts = receipts.into_iter();
        let mut blocks = None;
        let mut index = 0;
        let mut prepared = prepared.filter(|plan| {
            std::ptr::eq(plan.writes, writes) && tx.can_reuse_native_read(&plan.stamp)
        });
        let mut reused = JournalReplayReuse {
            inodes: prepared.is_some(),
            rows: 0,
        };
        for chunk in writes.chunks(MAX_JOURNAL_OVERWRITES) {
            let prepared = prepared.take();
            let mut nodes: [Option<Node>; MAX_JOURNAL_OVERWRITES] = std::array::from_fn(|slot| {
                prepared
                    .and_then(|plan| plan.nodes[slot].as_ref())
                    .map(|inode| inode.node.clone())
            });
            for (offset, (write, expected)) in chunk.iter().enumerate() {
                if expected.dataset_id != self.dataset
                    || expected.logical_bytes != BLOCK_BYTES as u64
                {
                    return Err(corrupt("Files journal receipt differs"));
                }
                let receipt = if journal_edit_survives(writes, index) {
                    let receipt = receipts
                        .next()
                        .ok_or_else(|| corrupt("Files journal receipt count differs"))?;
                    if receipt != *expected {
                        return Err(corrupt("Files journal receipt differs"));
                    }
                    Some(receipt)
                } else {
                    None
                };
                let node = match &mut nodes[inode_slot(chunk, offset)] {
                    Some(node) => node,
                    slot => slot.insert(replay_node(tx, write.inode)?),
                };
                let block = write.project(node)?;
                let reused = reuse.get(index).copied().unwrap_or(false);
                if needs_reused_receipt_check(writes, reuse, index) {
                    let table = match &mut blocks {
                        Some(table) => table,
                        slot => slot.insert(tx.open_table(BLOCKS).map_err(backend)?),
                    };
                    let found = table
                        .get(block_key(write.inode, block).as_slice())
                        .map_err(backend)?;
                    if found.as_ref().map(|raw| raw.value())
                        != Some(encode_receipt(expected).as_slice())
                    {
                        return Err(corrupt(
                            "Files reused journal receipt differs from the current block",
                        ));
                    }
                } else if !reused && let Some(receipt) = receipt {
                    let table = match &mut blocks {
                        Some(table) => table,
                        slot => slot.insert(tx.open_table(BLOCKS).map_err(backend)?),
                    };
                    table
                        .insert(
                            block_key(write.inode, block).as_slice(),
                            encode_receipt(&receipt).as_slice(),
                        )
                        .map_err(backend)?;
                }
                index += 1;
            }
            for (slot, node) in nodes.into_iter().enumerate() {
                let Some(node) = node else {
                    continue;
                };
                if let Some(inode) = prepared.and_then(|plan| plan.nodes[slot].as_ref()) {
                    let mut table = tx.open_table(NODES).map_err(backend)?;
                    let value = encode_node(&node);
                    if table
                        .replace_stamped(&inode.row, value.as_slice())
                        .map_err(backend)?
                    {
                        reused.rows += 1;
                    } else {
                        table
                            .insert(node.attrs.inode, value.as_slice())
                            .map_err(backend)?;
                    }
                } else {
                    put_node(tx, &node)?;
                }
            }
        }
        if receipts.next().is_some() {
            return Err(corrupt("Files journal receipt count differs"));
        }
        if !writes.is_empty() {
            advance_live_epoch(tx, writes.len() as u64)?;
        }
        Ok(reused)
    }
}

fn replay_node(tx: &kv::WriteTransaction<'_>, inode: u64) -> Result<Node> {
    let node = node_in(tx, inode)?;
    if crate::trees::private_in(tx, &node)?
        || tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        || tx
            .open_table(TRUNCATES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
    {
        return Err(Error::Stale);
    }
    Ok(node)
}
