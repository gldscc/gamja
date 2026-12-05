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
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;
use volume::KvOp;

const CATALOG_LOCK_SHARDS: usize = 64;
static PROJECTION_CATALOG_LOCKS: [CachePadded<Mutex<()>>; CATALOG_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; CATALOG_LOCK_SHARDS];

fn catalog_lock_shard(projection_id: &ProjectionId) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in projection_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (CATALOG_LOCK_SHARDS - 1)
}

impl ProjectionStore {
    /// Mount a projection in `O(1)` data copy (`copied_bytes == 0`), building virtual POSIX
    /// inodes referencing existing source chunk receipts.
    pub fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let spec = &req.spec;
        let _catalog_guard =
            PROJECTION_CATALOG_LOCKS[catalog_lock_shard(&spec.projection_id)].lock();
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
        if self
            .store
            .snapshot()?
            .get_with(&meta_key, |_| Ok(()))?
            .is_some()
        {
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
            let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
            let snap = self.store.snapshot()?;
            if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
                return Err(Error::Conflict(
                    format!("projection '{}' already exists", spec.projection_id).into(),
                ));
            }
            drop(snap);
            let mut ops = Vec::with_capacity(kv_entries.len() + 1);
            for (k, v) in &kv_entries {
                ops.push(KvOp::Put(k.as_slice(), v.as_slice()));
            }
            ops.push(KvOp::Put(meta_key.as_slice(), encoded_ref.as_slice()));
            overlay_guard.commit_kv_ops(&ops, WRITE_WAIT)?;
        } else {
            for chunk in kv_entries.chunks(max_ops) {
                let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
                let ops: Vec<KvOp<'_>> = chunk
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                    .collect();
                overlay_guard.commit_kv_ops(&ops, WRITE_WAIT)?;
            }
            let meta_commit = (|| -> Result<()> {
                let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
                let snap = self.store.snapshot()?;
                if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
                    return Err(Error::Conflict(
                        format!("projection '{}' already exists", spec.projection_id).into(),
                    ));
                }
                drop(snap);
                overlay_guard.commit_kv_ops(
                    &[KvOp::Put(meta_key.as_slice(), encoded_ref.as_slice())],
                    WRITE_WAIT,
                )
            })();
            if let Err(err) = meta_commit {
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
        let _catalog_guard =
            PROJECTION_CATALOG_LOCKS[catalog_lock_shard(&req.projection_id)].lock();
        self.delete_projection_locked(req)
    }

    fn delete_projection_locked(&self, req: &DeleteProjectionReq) -> Result<()> {
        let meta_key = keys::proj_meta_key(&req.projection_id);
        if self
            .store
            .snapshot()?
            .get_with(&meta_key, |_| Ok(()))?
            .is_none()
        {
            return Err(Error::NotFound);
        }
        self.delete_inode_keys(&req.projection_id)?;
        let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
        overlay_guard.commit_kv_ops(&[KvOp::Delete(meta_key.as_slice())], WRITE_WAIT)?;
        Ok(())
    }

    pub(crate) fn rollback_projection(&self, projection_id: &ProjectionId, cause: Error) -> Error {
        match self.delete_projection_locked(&DeleteProjectionReq {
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
            let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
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
            drop(snap);
            let ops: Vec<KvOp<'_>> = batch_keys
                .iter()
                .map(|key| KvOp::Delete(key.as_slice()))
                .collect();
            overlay_guard.commit_kv_ops(&ops, WRITE_WAIT)?;
            if page.next_cursor.is_none() || batch_keys.len() < page.entries.len() {
                break;
            }
        }
        Ok(())
    }
}
