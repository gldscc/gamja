//! Projection mount/unmount catalog writes, COW branch sync, and batched inode cleanup.

use super::super::{
    keys,
    tree_builder::{build_virtual_tree, encode_tree_kv_entries},
};
use super::state::ProjectionStore;
use crate::{SCAN_PAGE, WRITE_WAIT, branch::BranchStore};
use contracts::{
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionMode, ProjectionRef,
    },
};
use model::{Error, Result};
use std::sync::Arc;

impl ProjectionStore {
    /// Mount a projection in `O(1)` data copy (`copied_bytes == 0`), building virtual POSIX
    /// inodes referencing existing source chunk receipts.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let spec = &req.spec;
        let now_ms = self.now_ms();
        let now_secs = now_ms / 1000;
        let built = build_virtual_tree(spec, now_secs)?;

        let projection_ref = ProjectionRef {
            projection_id: spec.projection_id.clone(),
            export_path: spec.export_path.clone(),
            source: spec.source.clone(),
            mode: spec.mode.clone(),
            rbac: spec.rbac.clone(),
            file_count: built.file_count,
            dir_count: built.dir_count,
            total_bytes: built.total_bytes,
            copied_bytes: 0,
            created_at_ms: now_ms,
        };

        let meta_key = keys::proj_meta_key(&spec.projection_id);
        if self.store.snapshot()?.get(&meta_key)?.is_some() {
            return Err(Error::Conflict(
                format!("projection '{}' already exists", spec.projection_id).into(),
            ));
        }

        let kv_entries = encode_tree_kv_entries(&spec.projection_id, &built)?;
        let encoded_ref = keys::encode_projection_ref(&projection_ref)?;

        let max_ops = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .max(1);
        if kv_entries.len() < max_ops {
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                if tx.get(&meta_key)?.is_some() {
                    return Err(Error::Conflict(
                        format!("projection '{}' already exists", spec.projection_id).into(),
                    ));
                }
                for (k, v) in &kv_entries {
                    tx.put(k, v.as_slice())?;
                }
                tx.put(&meta_key, &encoded_ref)?;
                Ok(())
            })?;
        } else {
            for chunk in kv_entries.chunks(max_ops) {
                self.store.transaction_wait(WRITE_WAIT, |tx| {
                    for (k, v) in chunk {
                        tx.put(k, v.as_slice())?;
                    }
                    Ok(())
                })?;
            }
            if let Err(err) = self.store.transaction_wait(WRITE_WAIT, |tx| {
                if tx.get(&meta_key)?.is_some() {
                    return Err(Error::Conflict(
                        format!("projection '{}' already exists", spec.projection_id).into(),
                    ));
                }
                tx.put(&meta_key, &encoded_ref)
            }) {
                if let Err(cleanup_err) = self.delete_inode_keys(&spec.projection_id) {
                    model::log::warn(
                        "gamja-pool",
                        "failed to clean up staged projection inode keys after meta commit error",
                        &[
                            model::log::Field::display("projection_id", &spec.projection_id),
                            model::log::Field::display("cause", &err),
                            model::log::Field::display("error", &cleanup_err),
                        ],
                    );
                }
                return Err(err);
            }
        }

        if let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode {
            let branches =
                BranchStore::with_clock(Arc::clone(&self.store), Arc::clone(&self.clock_ms));
            match branches.get_branch(branch_id) {
                Ok(existing) => {
                    if existing.status != BranchStatus::Active {
                        let cause =
                            Error::Conflict(format!("branch '{branch_id}' is not active").into());
                        return Err(self.rollback_projection(&spec.projection_id, cause));
                    }
                }
                Err(Error::NotFound) => {
                    if let Err(err) = branches.create_branch(&CreateBranchReq {
                        branch_id: branch_id.clone(),
                        parent_branch: None,
                        scope: BranchScope::Namespace(format!("projection:{}", spec.projection_id)),
                        as_of: None,
                    }) {
                        return Err(self.rollback_projection(&spec.projection_id, err));
                    }
                }
                Err(err) => {
                    return Err(self.rollback_projection(&spec.projection_id, err));
                }
            }
        }

        Ok(projection_ref)
    }

    /// Unmount and delete a projection catalog and its `\x82proj_inode/` records.
    pub fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        req.validate()?;
        let meta_key = keys::proj_meta_key(&req.projection_id);
        if self.store.snapshot()?.get(&meta_key)?.is_none() {
            return Err(Error::NotFound);
        }
        self.delete_inode_keys(&req.projection_id)?;
        self.store
            .transaction_wait(WRITE_WAIT, |tx| tx.delete(&meta_key))?;
        Ok(())
    }

    pub(crate) fn rollback_projection(&self, projection_id: &ProjectionId, cause: Error) -> Error {
        match self.delete_projection(&DeleteProjectionReq {
            projection_id: projection_id.clone(),
        }) {
            Ok(()) => cause,
            Err(cleanup_err) => {
                model::log::warn(
                    "gamja-pool",
                    "projection rollback failed after mount error",
                    &[
                        model::log::Field::display("projection_id", projection_id),
                        model::log::Field::display("cause", &cause),
                        model::log::Field::display("error", &cleanup_err),
                    ],
                );
                Error::OutcomeUnknown(
                    format!(
                        "projection '{projection_id}' mount failed ({cause}) and rollback failed ({cleanup_err})"
                    )
                    .into(),
                )
            }
        }
    }

    fn delete_inode_keys(&self, projection_id: &ProjectionId) -> Result<()> {
        let prefix = keys::proj_inode_prefix(projection_id);
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&prefix, cursor.as_deref(), batch_limit)?;
            if page.entries.is_empty() {
                break;
            }
            let mut batch_keys = Vec::with_capacity(page.entries.len());
            for (k, _) in &page.entries {
                if !k.starts_with(&prefix) {
                    break;
                }
                batch_keys.push(k.clone());
            }
            if batch_keys.is_empty() {
                break;
            }
            if let Some(last) = batch_keys.last() {
                cursor = Some(last.clone());
            }
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                for key in &batch_keys {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            if page.next_cursor.is_none() || batch_keys.len() < page.entries.len() {
                break;
            }
        }
        Ok(())
    }
}
