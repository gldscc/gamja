use crate::{FileSystem, format::*, model::*};
use contracts::files::{EntryCondition, FileKind};
use contracts::{BlobPort, NamespacePort};

use super::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn rename(
        &self,
        source_parent: u64,
        source: &str,
        target_parent: u64,
        target: &str,
    ) -> Result<()> {
        self.rename_condition(
            source_parent,
            source,
            target_parent,
            target,
            EntryCondition::Any,
            EntryCondition::Any,
        )
    }
    pub fn rename_condition(
        &self,
        source_parent: u64,
        source: &str,
        target_parent: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> Result<()> {
        self.rename_impl(
            (source_parent, source, source_condition),
            (target_parent, target, target_condition),
            (false, None),
        )
    }
    pub fn rename_tree_condition(&self, edit: TreeEdit<'_>) -> Result<()> {
        self.rename_impl(
            (edit.source.parent, edit.source.name, edit.source.condition),
            (edit.target.parent, edit.target.name, edit.target.condition),
            (true, Some(edit.epoch)),
        )
    }
    fn rename_impl(
        &self,
        source_entry: (u64, &str, EntryCondition),
        target_entry: (u64, &str, EntryCondition),
        options: (bool, Option<u64>),
    ) -> Result<()> {
        let (source_parent, source, source_condition) = source_entry;
        let (target_parent, target, target_condition) = target_entry;
        let (trees, epoch) = options;
        name_key(source_parent, source)?;
        name_key(target_parent, target)?;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _namespace = self.locks.lock_namespace_exclusive()?;
            let tx = self.begin_write()?;
            if epoch.is_some_and(|e| crate::trees::epoch_in(&tx).ok() != Some(e)) {
                return Err(Error::Conflict);
            }
            let mut from = directory(&tx, source_parent)?;
            let mut to = if source_parent == target_parent {
                from.clone()
            } else {
                directory(&tx, target_parent)?
            };
            let (inode, cookie) = entry(&tx, source_parent, source)?.ok_or(Error::NotFound)?;
            let mut node = node_in(&tx, inode)?;
            crate::object::check_condition(source_condition, Some(&node))?;
            if !matches!(target_condition, EntryCondition::Any) {
                let target_node = entry(&tx, target_parent, target)?
                    .map(|(i, _)| node_in(&tx, i))
                    .transpose()?;
                crate::object::check_condition(target_condition, target_node.as_ref())?;
            }
            if source_parent == target_parent && source == target {
                return Ok(());
            }
            if node.attrs.kind == FileKind::Directory {
                let mut cursor = target_parent;
                for depth in 0..4096 {
                    if cursor == inode {
                        return Err(Error::Invalid);
                    }
                    if cursor == 1 {
                        break;
                    }
                    cursor = node_in(&tx, cursor)?.parent;
                    if depth == 4095 {
                        return Err(Error::Invalid);
                    }
                }
            }
            let mut replaced = None;
            if let Some((other, other_cookie)) = entry(&tx, target_parent, target)? {
                if other == inode {
                    return Ok(());
                }
                let mut other_node = node_in(&tx, other)?;
                if (other_node.attrs.kind == FileKind::Directory)
                    != (node.attrs.kind == FileKind::Directory)
                {
                    return Err(if other_node.attrs.kind == FileKind::Directory {
                        Error::IsDirectory
                    } else {
                        Error::NotDirectory
                    });
                }
                if other_node.attrs.kind == FileKind::Directory {
                    if !is_empty(&tx, other)? && !trees {
                        return Err(Error::NotEmpty);
                    }
                    if trees {
                        let mut cursor = source_parent;
                        for _ in 0..4096 {
                            if cursor == other {
                                return Err(Error::Invalid);
                            }
                            let n = node_in(&tx, cursor)?;
                            if n.parent == cursor {
                                break;
                            }
                            cursor = n.parent;
                        }
                        crate::trees::retire_in(&tx, other)?;
                    }
                    other_node.attrs.nlink = 0;
                    to.attrs.nlink = to
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("link count underflow"))?;
                } else {
                    other_node.attrs.nlink = other_node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("link count underflow"))?;
                }
                erase_entry(&tx, target_parent, target, other_cookie)?;
                other_node.touch(false)?;
                save_node(&tx, &other_node)?;
                replaced = Some(other);
            }
            erase_entry(&tx, source_parent, source, cookie)?;
            add_entry(&tx, target_parent, target, inode)?;
            if source_parent != target_parent && node.attrs.kind == FileKind::Directory {
                from.attrs.nlink = from
                    .attrs
                    .nlink
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("link count underflow"))?;
                to.attrs.nlink = to.attrs.nlink.checked_add(1).ok_or(Error::Resource)?;
            }
            node.parent = target_parent;
            node.touch(false)?;
            save_node(&tx, &node)?;
            if source_parent == target_parent {
                from.attrs.nlink = to.attrs.nlink;
                from.touch(true)?;
                save_node(&tx, &from)?;
            } else {
                from.touch(true)?;
                to.touch(true)?;
                save_node(&tx, &from)?;
                save_node(&tx, &to)?;
            }
            tx.commit().map_err(uncertain)?;
            drop(_namespace);
            if let Some(other) = replaced {
                let _inode = self.locks.inodes[other as usize % 64]
                    .write()
                    .map_err(|_| Error::Resource)?;
                self.reclaim_unlinked(other)?;
            }
            Ok(())
        })
    }
}
