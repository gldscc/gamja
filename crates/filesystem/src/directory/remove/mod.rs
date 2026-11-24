use crate::{FileSystem, format::*, model::*};
use contracts::{BlobPort, NamespacePort};
use kv::Durability;

use super::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn remove(&self, parent: u64, name: &str) -> Result<()> {
        self.remove_condition(parent, name, None)
    }
    pub fn remove_object(&self, parent: u64, name: &str, condition: EntryCondition) -> Result<()> {
        self.remove_condition(parent, name, Some(condition))
    }
    fn remove_condition(
        &self,
        parent: u64,
        name: &str,
        condition: Option<EntryCondition>,
    ) -> Result<()> {
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _namespace = self.namespace.lock().map_err(|_| Error::Resource)?;
            let inode = match self.lookup(parent, name) {
                Ok(inode) => inode,
                Err(Error::NotFound) if condition.is_some() => {
                    return match condition {
                        Some(EntryCondition::Version { .. }) => Err(Error::Conflict),
                        _ => Ok(()),
                    };
                }
                Err(error) => return Err(error),
            };
            let _inode = self.locks[inode as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            let mut tx = self.begin_write()?;
            tx.set_durability(Durability::Immediate).map_err(backend)?;
            let mut parent_node = directory(&tx, parent)?;
            let (current, cookie) = entry(&tx, parent, name)?.ok_or(Error::NotFound)?;
            if current != inode {
                return Err(Error::Stale);
            }
            let mut node = node_in(&tx, inode)?;
            if let Some(condition) = condition {
                crate::object::check_condition(condition, Some(&node))?;
            }
            if node.attrs.kind == Kind::Directory {
                if !is_empty(&tx, inode)? {
                    return Err(Error::NotEmpty);
                }
                node.attrs.nlink = 0;
                parent_node.attrs.nlink = parent_node
                    .attrs
                    .nlink
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("directory link count underflow"))?;
            } else {
                node.attrs.nlink = node
                    .attrs
                    .nlink
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("inode link count underflow"))?;
            }
            erase_entry(&tx, parent, name, cookie)?;
            node.touch(false)?;
            parent_node.touch(true)?;
            save_node(&tx, &node)?;
            save_node(&tx, &parent_node)?;
            tx.commit().map_err(uncertain)?;
            self.reclaim_unlinked(inode)
        })
    }
    pub fn link(&self, inode: u64, parent: u64, name: &str) -> Result<()> {
        self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
            let _namespace = self.namespace.lock().map_err(|_| Error::Resource)?;
            let _inode = self.locks[inode as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            let mut tx = self.begin_write()?;
            tx.set_durability(Durability::Immediate).map_err(backend)?;
            let mut parent_node = directory(&tx, parent)?;
            let mut node = node_in(&tx, inode)?;
            if node.attrs.kind == Kind::Directory {
                return Err(Error::Permission);
            }
            if node.attrs.nlink == 0 {
                return Err(Error::Stale);
            }
            if entry(&tx, parent, name)?.is_some() {
                return Err(Error::Exists);
            }
            add_entry(&tx, parent, name, inode)?;
            node.attrs.nlink = node.attrs.nlink.checked_add(1).ok_or(Error::Resource)?;
            node.touch(false)?;
            parent_node.touch(true)?;
            save_node(&tx, &node)?;
            save_node(&tx, &parent_node)?;
            tx.commit().map_err(uncertain)
        })
    }
}
