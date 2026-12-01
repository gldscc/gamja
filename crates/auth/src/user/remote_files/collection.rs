//! `CollectionStorage` implementation for [`super::RemoteFilesStorage`].

use super::{
    RemoteFilesStorage,
    io::{map_files_error, to_node},
    policy::RemoteFilesPolicy,
};
use crate::user::storage::{Collection, CollectionStorage, MoveOutcome, Node};
use contracts::files::{
    EntryCondition, FileAttributes, TreeEditKind, TreeEditRequest, TreeEntrySpec,
};
use model::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};

impl<P: RemoteFilesPolicy> RemoteFilesStorage<P> {
    fn execute_tree_edit(
        &self,
        edit: Collection<'_>,
        kind: TreeEditKind,
        check_source_writable: bool,
        cancel: &AtomicBool,
    ) -> Result<(String, FileAttributes)> {
        self.with_share(edit.share, |a, c, shares| {
            if check_source_writable {
                self.check_writable_path(c, shares, edit.source)?;
            }
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            if matches!(kind, TreeEditKind::MoveTree) && cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict("move cancelled".into()));
            }
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = a.target_condition(edit.target, edit.target_version)?;
            let (from, name) = a.parent(edit.source)?;
            let (to, target) = a.parent(edit.target)?;
            let attrs = a
                .files
                .tree_edit(
                    &TreeEditRequest {
                        kind,
                        source: TreeEntrySpec {
                            parent: from,
                            name,
                            condition: EntryCondition::Version {
                                inode: source.inode,
                                generation: source.generation,
                                change: source.change,
                            },
                        },
                        target: TreeEntrySpec {
                            parent: to,
                            name: target.clone(),
                            condition: target_cond,
                        },
                        epoch: edit.epoch,
                        recursive: if matches!(kind, TreeEditKind::MoveTree) {
                            true
                        } else {
                            edit.recursive
                        },
                    },
                    cancel,
                )
                .map_err(map_files_error)?;
            Ok((target, attrs))
        })
    }
}

impl<P: RemoteFilesPolicy> CollectionStorage for RemoteFilesStorage<P> {
    fn tree_epoch(&self, share: &str) -> Result<u64> {
        self.with_share(share, |a, _, _| {
            a.files.tree_epoch().map_err(map_files_error)
        })
    }

    fn copy_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<Node> {
        let kind = if !edit.recursive && edit.target_version.is_some() {
            TreeEditKind::CopyDirectoryProperties
        } else {
            TreeEditKind::CopyTree
        };
        let (target, attrs) = self.execute_tree_edit(edit, kind, false, cancel)?;
        Ok(to_node(target, attrs))
    }

    fn move_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<MoveOutcome> {
        let _ = self.execute_tree_edit(edit, TreeEditKind::MoveTree, true, cancel)?;
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}
