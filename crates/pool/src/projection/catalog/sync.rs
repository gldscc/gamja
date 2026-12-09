//! Projection mount/unmount catalog writes, COW branch sync, and batched inode cleanup.

use super::super::{
    keys,
    tree_builder::{MAX_STAGED_KV_BATCH_BYTES, TreeKvBatchEncoder, build_virtual_tree},
};
use super::state::ProjectionStore;
use crate::{SCAN_PAGE, WRITE_WAIT, branch::BranchStore};
use contracts::{
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    storage::{KvBatchOp, encode_tkv1_ops},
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
    fn commit_durable_kv_ops(&self, ops: &[KvOp<'_>]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        self.durability.before_write(0)?;
        let encoded = encode_tkv1_ops(
            ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => KvBatchOp::Put(k, v),
                KvOp::Delete(k) => KvBatchOp::Delete(k),
            }),
            ops.len() * 64,
        )?;
        if !self.durability.commit_kv_ops(0, &encoded)? {
            let overlay_guard = self.store.begin_overlay_write_wait(WRITE_WAIT)?;
            overlay_guard
                .commit_kv_ops(ops, WRITE_WAIT)
                .map_err(volume::KvCommitFailure::into_error)?;
        }
        self.durability.after_commit(0, self.store.generation()?)
    }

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

        // Reconcile any orphaned staged inode keys left by an interrupted prior create
        // (e.g. process crash mid-staging before meta_key was written) so a retry under
        // the same projection_id can never inherit stale rows.
        self.delete_inode_keys(&spec.projection_id)?;

        let encoded_ref = keys::encode_projection_ref(&projection_ref)?;

        let limits = self.store.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = limits
            .max_write_bytes
            .min(MAX_STAGED_KV_BATCH_BYTES)
            .saturating_sub(meta_key.len() + encoded_ref.len() + 64)
            .max(1);
        let mut encoder = TreeKvBatchEncoder::new(&spec.projection_id, &built);
        let mut batch = Vec::new();
        encoder.next_batch(max_ops, max_bytes, &mut batch)?;

        if encoder.is_done() && batch.len() < max_ops {
            let snap = self.store.snapshot()?;
            if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
                return Err(Error::Conflict(
                    format!("projection '{}' already exists", spec.projection_id).into(),
                ));
            }
            drop(snap);
            let mut ops = Vec::with_capacity(batch.len() + 1);
            for (k, v) in &batch {
                ops.push(KvOp::Put(k.as_slice(), v.as_slice()));
            }
            ops.push(KvOp::Put(meta_key.as_slice(), encoded_ref.as_slice()));
            self.commit_durable_kv_ops(&ops)?;
        } else {
            let staged_commit = (|| -> Result<()> {
                loop {
                    if !batch.is_empty() {
                        let ops: Vec<KvOp<'_>> = batch
                            .iter()
                            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                            .collect();
                        self.commit_durable_kv_ops(&ops)?;
                    }
                    if encoder.is_done() {
                        break;
                    }
                    encoder.next_batch(max_ops, max_bytes, &mut batch)?;
                }
                let snap = self.store.snapshot()?;
                if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
                    return Err(Error::Conflict(
                        format!("projection '{}' already exists", spec.projection_id).into(),
                    ));
                }
                drop(snap);
                self.commit_durable_kv_ops(&[KvOp::Put(
                    meta_key.as_slice(),
                    encoded_ref.as_slice(),
                )])
            })();
            if let Err(err) = staged_commit {
                if let Err(cleanup_err) = self.delete_inode_keys(&spec.projection_id) {
                    model::log::warn(
                        "gamja-pool",
                        "failed to clean up staged projection inode keys after create error",
                        &[
                            model::log::Field::display("projection_id", &spec.projection_id),
                            model::log::Field::display("cause", &err),
                            model::log::Field::display("error", &cleanup_err),
                        ],
                    );
                    return Err(Error::OutcomeUnknown(
                        format!(
                            "projection '{}' create failed ({err}) and staged cleanup failed ({cleanup_err})",
                            spec.projection_id
                        )
                        .into(),
                    ));
                }
                return Err(err);
            }
        }

        if let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode {
            let branches =
                BranchStore::with_clock(Arc::clone(&self.store), Arc::clone(&self.clock_ms))
                    .with_durability(Arc::clone(&self.durability));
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
        self.commit_durable_kv_ops(&[KvOp::Delete(meta_key.as_slice())])?;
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
        let mut pages = crate::PageCursorIter::from_fetcher(
            &prefix,
            batch_limit,
            |after: Option<&[u8]>, limit: usize| {
                let snap = self.store.snapshot()?;
                let page = snap.scan_prefix(&prefix, after, limit)?;
                Ok(page)
            },
        );
        while let Some(page) = pages.next_page()? {
            let ops: Vec<KvOp<'_>> = page
                .entries
                .iter()
                .take_while(|(k, _)| k.starts_with(&prefix))
                .map(|(key, _)| KvOp::Delete(key.as_slice()))
                .collect();
            if ops.is_empty() {
                break;
            }
            self.commit_durable_kv_ops(&ops)?;
        }
        Ok(())
    }
}
