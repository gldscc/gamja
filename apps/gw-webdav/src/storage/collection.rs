//! `CollectionStorage` implementation for `RemoteFilesStorage`.

use super::{
    RemoteFilesStorage,
    io::{map_files_error, to_node},
};
use auth::user::storage::{Collection, CollectionStorage, MoveOutcome, Node};
use contracts::files::{EntryCondition, TreeEditKind, TreeEditRequest, TreeEntrySpec};
use model::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};

impl CollectionStorage for RemoteFilesStorage {
    fn tree_epoch(&self, share: &str) -> Result<u64> {
        self.with_share(share, |a, _, _| {
            a.files.tree_epoch().map_err(map_files_error)
        })
    }

    fn copy_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<Node> {
        self.with_share(edit.share, |a, c, shares| {
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = a.target_condition(edit.target, edit.target_version)?;
            let (from, name) = a.parent(edit.source)?;
            let (to, target) = a.parent(edit.target)?;
            let kind = if !edit.recursive && edit.target_version.is_some() {
                TreeEditKind::CopyDirectoryProperties
            } else {
                TreeEditKind::CopyTree
            };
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
                        recursive: edit.recursive,
                    },
                    cancel,
                )
                .map_err(map_files_error)?;
            Ok(to_node(target, attrs))
        })
    }

    fn move_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<MoveOutcome> {
        self.with_share(edit.share, |a, c, shares| {
            self.check_writable_path(c, shares, edit.source)?;
            self.check_writable_path(c, shares, edit.target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict("move cancelled".into()));
            }
            let source = a.version(edit.source, edit.source_version)?;
            let target_cond = a.target_condition(edit.target, edit.target_version)?;
            let (from, name) = a.parent(edit.source)?;
            let (to, target) = a.parent(edit.target)?;
            a.files
                .tree_edit(
                    &TreeEditRequest {
                        kind: TreeEditKind::MoveTree,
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
                            name: target,
                            condition: target_cond,
                        },
                        epoch: edit.epoch,
                        recursive: true,
                    },
                    cancel,
                )
                .map_err(map_files_error)?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }
}
