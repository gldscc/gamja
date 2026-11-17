use super::*;
use crate::directory::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn retire_stage(&self, inode: u64) -> Result<()> {
        let _ns = self.namespace.lock().map_err(|_| Error::Resource)?;
        let mut tx = self.database.begin_write().map_err(backend)?;
        tx.set_durability(Durability::Immediate).map_err(backend)?;
        let mut node = node_in(&tx, inode)?;
        node.attrs.nlink = 0;
        save_node(&tx, &node)?;
        retire_in(&tx, inode)?;
        let count = tx
            .open_table(TREE_STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .map_or(1, |v| v.value());
        tx.open_table(TREE_STAGES)
            .map_err(backend)?
            .insert(inode, count | ABORTED)
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }
    /// Detach at most limit child entries. Blob reclamation and opened inode protection stay native.
    pub(crate) fn reap_trees(&self, limit: usize) -> Result<()> {
        if !self
            .reclaim_allowed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        let mut garbage = Vec::new();
        {
            let _ns = self.namespace.lock().map_err(|_| Error::Resource)?;
            {
                let snapshot = self.database.begin_read().map_err(backend)?;
                let table = snapshot.open_table(RETIRED_TREES).map_err(backend)?;
                if table
                    .iter()
                    .map_err(backend)?
                    .next()
                    .transpose()
                    .map_err(backend)?
                    .is_none()
                {
                    return Ok(());
                }
            }
            let mut tx = self.database.begin_write().map_err(backend)?;
            tx.set_durability(Durability::Immediate).map_err(backend)?;
            let root = tx
                .open_table(RETIRED_TREES)
                .map_err(backend)?
                .iter()
                .map_err(backend)?
                .next()
                .transpose()
                .map_err(backend)?
                .map(|(k, _)| k.value());
            let Some(root) = root else {
                return Ok(());
            };
            let prefix = root.to_be_bytes();
            let rows = {
                let table = tx.open_table(ENTRIES).map_err(backend)?;
                let mut rows = Vec::new();
                for row in table
                    .range(prefix.as_slice()..)
                    .map_err(backend)?
                    .take(limit)
                {
                    let (key, value) = row.map_err(backend)?;
                    if !key.value().starts_with(&prefix) {
                        break;
                    }
                    let value = value.value();
                    if value.len() != 16 {
                        return Err(corrupt("invalid retired directory entry"));
                    }
                    rows.push((
                        std::str::from_utf8(&key.value()[8..])
                            .map_err(|_| Error::Invalid)?
                            .to_owned(),
                        u64::from_be_bytes(value[..8].try_into().unwrap()),
                        u64::from_be_bytes(value[8..].try_into().unwrap()),
                    ));
                }
                rows
            };
            for (name, id, cookie) in rows {
                let mut node = node_in(&tx, id)?;
                erase_entry(&tx, root, &name, cookie)?;
                if node.attrs.kind == Kind::Directory {
                    node.attrs.nlink = 0;
                    retire_in(&tx, id)?;
                } else {
                    node.attrs.nlink = node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("retired link underflow"))?;
                    garbage.push(id);
                }
                save_node(&tx, &node)?;
            }
            if is_empty(&tx, root)? {
                tx.open_table(RETIRED_TREES)
                    .map_err(backend)?
                    .remove(root)
                    .map_err(backend)?;
                garbage.push(root);
            }
            tx.commit().map_err(uncertain)?;
        }
        for id in garbage {
            let _inode = self.locks[id as usize % 64]
                .lock()
                .map_err(|_| Error::Resource)?;
            self.reclaim_unlinked(id)?;
        }
        Ok(())
    }
}
