//! Projection mount/unmount catalog writes, COW branch sync, and batched inode cleanup.

use super::super::{
    keys, overlay,
    tree_builder::{BuiltTree, MAX_STAGED_KV_BATCH_BYTES, TreeKvBatchEncoder, build_virtual_tree},
};
use super::state::ProjectionStore;
use crate::{SCAN_PAGE, WRITE_WAIT, branch::BranchStore};
use contracts::{
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    storage::{KvBatchOp, encode_tkv1_ops},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRef,
    },
};
use model::{CachePadded, Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;
use volume::{KvCommitFailure, KvOp};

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

/// Classified failure of a projection create, split at the catalog publish boundary.
enum PublishFailure {
    /// The catalog row was never written: staged rows are invisible and safe to discard.
    BeforePublish(Error),
    /// The catalog publish batch may be durable: staged rows must survive until a same-id
    /// retry (after restart) reconciles the outcome.
    Uncertain(Error),
}

impl ProjectionStore {
    fn commit_durable_kv_ops(&self, ops: &[KvOp<'_>]) -> std::result::Result<(), KvCommitFailure> {
        if ops.is_empty() {
            return Ok(());
        }
        self.durability
            .before_write(0)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let encoded = encode_tkv1_ops(
            ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => KvBatchOp::Put(k, v),
                KvOp::Delete(k) => KvBatchOp::Delete(k),
            }),
            ops.len() * 64,
        )
        .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let replicated = self
            .durability
            .commit_kv_ops(0, &encoded)
            .map_err(KvCommitFailure::MayBeDurable)?;
        if !replicated {
            let overlay_guard = self
                .store
                .begin_overlay_write_wait(WRITE_WAIT)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            overlay_guard.commit_kv_ops(ops, WRITE_WAIT)?;
        }
        self.store
            .generation()
            .and_then(|generation| self.durability.after_commit(0, generation))
            .map_err(KvCommitFailure::MayBeDurable)
    }

    fn commit_kv(&self, ops: &[KvOp<'_>]) -> Result<()> {
        self.commit_durable_kv_ops(ops)
            .map_err(KvCommitFailure::into_error)
    }

    /// Mount a projection in `O(1)` data copy (`copied_bytes == 0`), building virtual POSIX
    /// inodes referencing existing source chunk receipts.
    ///
    /// Publish order: the COW branch is made usable first, the inode tree is staged under the
    /// invisible `\x82proj_inode/` prefix next, and the `\x82proj/` catalog row is written last
    /// while holding the branch catalog/overlay locks and re-verifying that the branch is still
    /// `Active` and readable. A visible projection therefore always has a usable branch and a
    /// complete tree at publication time. The catalog row is the single existence authority: any
    /// visible row (identical spec or not) is a `Conflict`, while an unpublished attempt's
    /// staging is reconciled and rebuilt.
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

        // No catalog row is visible, so any `\x82proj_inode/` rows under this id are staging
        // from an interrupted or outcome-unknown prior attempt; reconcile them so the retry
        // never inherits stale rows.
        self.delete_inode_keys(&spec.projection_id)?;
        self.ensure_projection_branch(spec)?;

        let encoded_ref = keys::encode_projection_ref(&projection_ref)?;
        match self.stage_and_publish(spec, &built, &meta_key, &encoded_ref) {
            Ok(()) => Ok(projection_ref),
            Err(PublishFailure::BeforePublish(err)) => {
                Err(self.discard_staged_tree(&spec.projection_id, err))
            }
            Err(PublishFailure::Uncertain(err)) => Err(Error::OutcomeUnknown(
                format!(
                    "projection '{}' catalog publish outcome unknown ({err}); staged tree retained for same-id retry",
                    spec.projection_id
                )
                .into(),
            )),
        }
    }

    /// Make the projection's read path usable before anything is staged or published.
    fn ensure_projection_branch(&self, spec: &MountProjectionSpec) -> Result<()> {
        let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode else {
            return overlay::verify_readable(&self.store, &spec.mode);
        };
        let branches = BranchStore::with_clock(Arc::clone(&self.store), Arc::clone(&self.clock_ms))
            .with_durability(Arc::clone(&self.durability));
        match branches.get_branch(branch_id) {
            Ok(existing) if existing.status != BranchStatus::Active => {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' is not active").into(),
                ));
            }
            Ok(_) => {}
            Err(Error::NotFound) => {
                branches.create_branch(&CreateBranchReq {
                    branch_id: branch_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Namespace(format!("projection:{}", spec.projection_id)),
                    as_of: None,
                })?;
            }
            Err(err) => return Err(err),
        }
        overlay::verify_readable(&self.store, &spec.mode)
    }

    /// Re-verify that the projection's COW branch is still `Active` and opens through the
    /// production read path. Caller must hold `branch::lock_catalog()` and
    /// `branch::lock_overlay(branch_id)`.
    fn verify_branch_usable(&self, spec: &MountProjectionSpec) -> Result<()> {
        if let ProjectionMode::CowBranchOverlay { branch_id } = &spec.mode {
            let snap = self.store.snapshot()?;
            let existing = ::branch::view::get_branch_from_snapshot(&snap, branch_id)?;
            if existing.status != BranchStatus::Active {
                return Err(Error::Conflict(
                    format!("branch '{branch_id}' is not active").into(),
                ));
            }
            drop(snap);
        }
        overlay::verify_readable(&self.store, &spec.mode)
    }

    /// Stage the inode tree, then publish the catalog row as the final (or only) batch.
    fn stage_and_publish(
        &self,
        spec: &MountProjectionSpec,
        built: &BuiltTree,
        meta_key: &[u8],
        encoded_ref: &[u8],
    ) -> std::result::Result<(), PublishFailure> {
        let limits = self.store.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = limits
            .max_write_bytes
            .min(MAX_STAGED_KV_BATCH_BYTES)
            .saturating_sub(meta_key.len() + encoded_ref.len() + 64)
            .max(1);
        let mut encoder = TreeKvBatchEncoder::new(&spec.projection_id, built);
        let mut batch = Vec::new();
        encoder
            .next_batch(max_ops, max_bytes, &mut batch)
            .map_err(PublishFailure::BeforePublish)?;

        if encoder.is_done() && batch.len() < max_ops {
            // The whole tree fits beside the catalog row: publish both atomically.
            let mut ops = Vec::with_capacity(batch.len() + 1);
            ops.extend(
                batch
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice())),
            );
            ops.push(KvOp::Put(meta_key, encoded_ref));
            return self.commit_publish(spec, &ops);
        }

        loop {
            if !batch.is_empty() {
                let ops: Vec<KvOp<'_>> = batch
                    .iter()
                    .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                    .collect();
                self.commit_kv(&ops)
                    .map_err(PublishFailure::BeforePublish)?;
            }
            if encoder.is_done() {
                break;
            }
            encoder
                .next_batch(max_ops, max_bytes, &mut batch)
                .map_err(PublishFailure::BeforePublish)?;
        }
        self.commit_publish(spec, &[KvOp::Put(meta_key, encoded_ref)])
    }

    fn commit_publish(
        &self,
        spec: &MountProjectionSpec,
        ops: &[KvOp<'_>],
    ) -> std::result::Result<(), PublishFailure> {
        // Serialize COW catalog publication with branch lifecycle mutations (`lock_catalog` ->
        // `lock_overlay`, matching `BranchStore::delete_branch`, `BranchStore::merge_branch`,
        // and `WormLockStore`) so a concurrent branch deletion or merge cannot make the branch
        // unusable before the `\x82proj/` catalog row commits.
        //
        // Lock order: `PROJECTION_CATALOG_LOCKS` -> `BRANCH_CATALOG_LOCK` -> `BRANCH_OVERLAY_LOCKS`.
        let _branch_guards = match &spec.mode {
            ProjectionMode::ReadOnly => None,
            ProjectionMode::CowBranchOverlay { branch_id } => {
                let catalog_guard = crate::branch::lock_catalog();
                let overlay_guard = crate::branch::lock_overlay(branch_id);
                self.verify_branch_usable(spec)
                    .map_err(PublishFailure::BeforePublish)?;
                Some((catalog_guard, overlay_guard))
            }
        };
        self.commit_durable_kv_ops(ops).map_err(|failure| {
            if failure.may_be_durable() {
                PublishFailure::Uncertain(failure.into_error())
            } else {
                PublishFailure::BeforePublish(failure.into_error())
            }
        })
    }

    /// Discard staging of a create whose catalog row was never written.
    fn discard_staged_tree(&self, projection_id: &ProjectionId, cause: Error) -> Error {
        match self.delete_inode_keys(projection_id) {
            Ok(()) => cause,
            Err(cleanup_err) => {
                model::log::warn(
                    "gamja-pool",
                    "failed to discard staged projection inode keys after create error",
                    &[
                        model::log::Field::display("projection_id", projection_id),
                        model::log::Field::display("cause", &cause),
                        model::log::Field::display("error", &cleanup_err),
                    ],
                );
                Error::OutcomeUnknown(
                    format!(
                        "projection '{projection_id}' create failed ({cause}) and staged cleanup failed ({cleanup_err})"
                    )
                    .into(),
                )
            }
        }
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
        self.commit_kv(&[KvOp::Delete(meta_key.as_slice())])?;
        Ok(())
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
            self.commit_kv(&ops)?;
        }
        Ok(())
    }
}
