use super::*;
use crate::directory::common::*;
use contracts::files::FileKind;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn retire_stage(&self, inode: u64) -> Result<()> {
        let _ns = self.locks.lock_namespace_exclusive()?;
        let tx = self.begin_write()?;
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
            .lifecycle
            .reclaim_allowed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        let mut garbage = Vec::new();
        {
            let _ns = self.locks.lock_namespace_exclusive()?;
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
            let tx = self.begin_write()?;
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
                    let mut cursor = ::model::binary::ByteCursor::new(value);
                    rows.push((
                        std::str::from_utf8(&key.value()[8..])
                            .map_err(|_| Error::Invalid)?
                            .to_owned(),
                        cursor.read_u64_be()?,
                        cursor.read_u64_be()?,
                    ));
                }
                rows
            };
            let mut freed_bytes = 0u64;
            for (name, id, cookie) in rows {
                let mut node = node_in(&tx, id)?;
                erase_entry(&tx, root, &name, cookie)?;
                if node.attrs.kind == FileKind::Directory {
                    node.attrs.nlink = 0;
                    retire_in(&tx, id)?;
                } else {
                    node.attrs.nlink = node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("retired link underflow"))?;
                    if node.attrs.kind == FileKind::File && node.attrs.nlink == 0 {
                        freed_bytes = freed_bytes.saturating_add(node.attrs.size);
                    }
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
            if freed_bytes > 0 {
                self.stage_dataset_bytes_delta(
                    &tx,
                    contracts::ops::signed_usage_delta(0, freed_bytes),
                )?;
            }
            tx.commit().map_err(uncertain)?;
        }
        for id in garbage {
            let _inode = self.locks.inodes[id as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            self.reclaim_unlinked(id)?;
        }
        Ok(())
    }
}
