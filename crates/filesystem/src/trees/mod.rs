//! Private collection staging, atomic namespace replacement and bounded retirement.
mod copy;
mod retire;
pub(crate) const ABORTED: u64 = 1 << 63;
use crate::{FileSystem, format::*, model::*};
use contracts::{BlobPort, NamespacePort};
use kv::{Durability, WriteTransaction};
fn private(
    node: &Node,
    owner_at: impl Fn(u64) -> Result<Option<u64>>,
    is_staged: impl FnOnce(u64) -> Result<bool>,
) -> Result<bool> {
    match owner_at(node.attrs.inode)?.or(owner_at(node.parent)?) {
        Some(owner) => is_staged(owner),
        None => Ok(false),
    }
}

pub(crate) fn private_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    let owners = tx.open_table(TREE_OWNERS).map_err(backend)?;
    private(
        node,
        |inode| Ok(owners.get(inode).map_err(backend)?.map(|v| v.value())),
        |owner| {
            Ok(tx
                .open_table(TREE_STAGES)
                .map_err(backend)?
                .get(owner)
                .map_err(backend)?
                .is_some())
        },
    )
}
pub(crate) fn epoch_in(tx: &WriteTransaction) -> Result<u64> {
    Ok(tx
        .open_table(SYSTEM)
        .map_err(backend)?
        .get("live_epoch")
        .map_err(backend)?
        .map_or(0, |v| v.value()))
}
pub(crate) fn retire_in(tx: &WriteTransaction, inode: u64) -> Result<()> {
    tx.open_table(RETIRED_TREES)
        .map_err(backend)?
        .insert(inode, 1)
        .map_err(backend)?;
    Ok(())
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn ensure_trees(&self) -> Result<()> {
        {
            let tx = self.database.begin_read().map_err(backend)?;
            if tx
                .open_table(SYSTEM)
                .map_err(backend)?
                .get("trees_version")
                .map_err(backend)?
                .map(|v| v.value())
                == Some(1)
            {
                return Ok(());
            }
        }
        let mut tx = self.begin_write()?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        tx.open_table(TREE_OWNERS).map_err(backend)?;
        tx.open_table(TREE_STAGES).map_err(backend)?;
        tx.open_table(RETIRED_TREES).map_err(backend)?;
        tx.open_table(SYSTEM)
            .map_err(backend)?
            .insert("trees_version", 1)
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }
    pub fn live_epoch(&self) -> Result<u64> {
        let tx = self.database.begin_read().map_err(backend)?;
        Ok(tx
            .open_table(SYSTEM)
            .map_err(backend)?
            .get("live_epoch")
            .map_err(backend)?
            .map_or(0, |v| v.value()))
    }
    pub(crate) fn recover_trees(&self) -> Result<()> {
        let mut after = None;
        loop {
            let rows = {
                let tx = self.database.begin_read().map_err(backend)?;
                let t = tx.open_table(TREE_STAGES).map_err(backend)?;
                let bound = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                t.range((bound, std::ops::Bound::Unbounded))
                    .map_err(backend)?
                    .take(32)
                    .map(|r| r.map(|(k, v)| (k.value(), v.value())).map_err(backend))
                    .collect::<Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                break;
            }
            after = rows.last().map(|r| r.0);
            for (id, state) in rows {
                if state & ABORTED == 0 {
                    self.retire_stage(id)?;
                }
            }
        }
        Ok(())
    }
    pub(crate) fn hidden_tree_node(&self, tx: &kv::ReadTransaction, node: &Node) -> Result<bool> {
        let owners = tx.open_table(TREE_OWNERS).map_err(backend)?;
        private(
            node,
            |inode| Ok(owners.get(inode).map_err(backend)?.map(|v| v.value())),
            |owner| {
                Ok(tx
                    .open_table(TREE_STAGES)
                    .map_err(backend)?
                    .get(owner)
                    .map_err(backend)?
                    .is_some())
            },
        )
    }
}
