//! The typed Files part of an already-approved Store checkpoint.
use super::*;
use crate::directory::common::{advance_live_epoch, put_node};
use ::model::PreparedReceipt;
use std::sync::Arc;

mod approval;
mod extent;
pub use extent::{ApprovedEdit, ApprovedWrite, WriteFragment, WriteSource};
#[cfg(test)]
mod tests;

/// The edits in one approval record, in approval order.
pub type ApprovedBatch = Arc<[ApprovedEdit]>;

/// References to the approval records newer than the captured root's cut, in approval order.
#[derive(Clone)]
pub struct ApprovedView(Arc<SharedBatches>);

struct SharedBatches {
    batches: Vec<ApprovedBatch>,
    _memory: kv::MemoryLease,
}

impl ApprovedView {
    /// The shared projection charges the owned list to its Store budget.
    pub fn budgeted(batches: Vec<ApprovedBatch>, memory: kv::MemoryLease) -> Option<Self> {
        batches.iter().any(|batch| !batch.is_empty()).then(|| {
            Self(Arc::new(SharedBatches {
                batches,
                _memory: memory,
            }))
        })
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &ApprovedEdit> {
        self.0.batches.iter().flat_map(|batch| batch.iter())
    }
}

/// Read-only byte source backing an approved filesystem write extent during journal
/// replay or checkpoint materialization.
///
/// Copies `[offset, offset + length)` from an immutable approved payload against the
/// supplied [`kv::Snapshot`] into `output` without re-running upload admission.
pub trait ApprovedPayload: Send + Sync {
    fn copy_range(
        &self,
        snapshot: &kv::Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> ::model::Result<()>;
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Bind an already-admitted Pool writer to this Files namespace.
    pub fn adopt_journal_checkpoint<'tx>(
        &self,
        tx: kv::NativeTransaction<'tx>,
    ) -> Result<kv::WriteTransaction<'tx>> {
        self.database.adopt_native_write(tx).map_err(backend)
    }

    /// Conservative operation and byte charges for staging one approved write in a shared writer.
    /// Blob preparation and the journal cursor have separate budgets.
    pub fn approved_write_checkpoint_cost(&self, edit: ApprovedWrite) -> Result<(usize, usize)> {
        let mut fragments = 0usize;
        let mut partial = 0usize;
        for fragment in edit.fragments()? {
            fragments += 1;
            if !fragment.is_full() {
                partial += 1;
            }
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
        cost = cost + node + stage + truncate + owner + owner + tree_stage;
        for _ in 0..fragments {
            cost = cost + block;
        }
        for _ in 0..partial {
            cost = cost + block_read;
        }
        Ok((cost.operations, cost.bytes))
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
