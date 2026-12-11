//! Unified crash-resumable Dataset Retirement State Machine (`retire/<kind>/<dataset>`)
//! for `Bucket`, `Registry`, and `Share` containers.

use super::{
    Catalog,
    active::{RetirePhase, RetiredRecord, decode, encode},
    kv_store::{KvCondition, KvMutation, put_kv},
};
use contracts::{
    branch::BranchScope,
    containers::{RETIRE_RECORD_PREFIX, RetireKind},
    ops::quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

const RETIRE_PAYLOAD_BATCH: usize = 32;
const RETIRE_KV_BATCH: usize = 64;

impl Catalog {
    /// Commit `retire/*` bookkeeping through the epoch-advancing catalog write path. Retirement
    /// records never enter `active`, so this replica's cache observes its own commit.
    fn commit_retire(&self, changes: Vec<KvMutation>) -> Result<()> {
        let committed = self.records.commit(|_| Ok(changes))?;
        self.observe_commit(&committed);
        Ok(())
    }

    fn commit_retire_with_raw_deletes(
        &self,
        changes: Vec<KvMutation>,
        raw_deletes: &[&[u8]],
    ) -> Result<()> {
        let committed = self
            .records
            .commit_with_raw_deletes(|_| Ok(changes), raw_deletes)?;
        self.observe_commit(&committed);
        Ok(())
    }

    pub(in crate::catalog) fn owning_owner(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<pool::approval::Owner>> {
        if self.root_nfs_dataset == Some(dataset.0) {
            Ok(Arc::clone(&self.pool))
        } else {
            let shard = self.microstore_router.shard_for_dataset_healthy(dataset)?;
            Ok(Arc::clone(&shard.owner))
        }
    }

    /// Enqueue a `Registry` dataset into the unified crash-resumable `retire/registry/<dataset>`
    /// retirement FSM after fencing active writes.
    pub fn retire_registry_dataset(&self, dataset: DatasetId) -> Result<()> {
        let _mutation = self.mutation.lock();
        let _closed = self.gates[dataset.0 as usize % 64].close()?;
        let key = RetireKind::Registry.record_key(dataset.0);
        let record = RetiredRecord {
            kind: RetireKind::Registry,
            dataset: dataset.0,
            container_key: None,
            phase: RetirePhase::FenceHistory,
            history_fenced: false,
            owner_shard: None,
        };
        if self.records.load(&key)?.is_some() {
            return Ok(());
        }
        self.commit_retire(vec![put_kv(key, encode(&record)?)])?;
        if let Ok(owner) = self.owning_owner(dataset) {
            owner.pool().evict_dataset_caches(dataset);
        }
        Ok(())
    }

    /// Execute one bounded crash-resumable retirement step for the next pending `retire/*` entry.
    pub fn retire_step(&self) -> Result<()> {
        let _ = self.retire_step_once()?;
        Ok(())
    }

    /// Execute one bounded retirement step; returns `true` if a pending retirement record was advanced.
    /// Fail the next Finalize batch commit for `dataset` (deterministic retirement fault tests).
    #[cfg(test)]
    pub(crate) fn fail_next_finalize_commit(&self, dataset: DatasetId) {
        tests::arm_finalize_failure(dataset);
    }

    /// Whether the next retirement step is `RetirePhase::Finalize` (deterministic fault tests).
    #[cfg(test)]
    pub(crate) fn next_retire_step_is_finalize(&self) -> Result<bool> {
        let (keys, _) = self.records.list(RETIRE_RECORD_PREFIX, None, 1)?;
        let Some(key) = keys.first() else {
            return Ok(false);
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok(false);
        };
        let retired: RetiredRecord = decode(&bytes)?;
        Ok(retired.phase == RetirePhase::Finalize)
    }

    pub fn retire_step_once(&self) -> Result<bool> {
        Ok(self.retire_step_with_finalized()?.0)
    }

    /// Execute one bounded retirement step; returns `(advanced, finalized_dataset)` where
    /// `finalized_dataset` is `Some(ds)` when `ds` completed `RetirePhase::ReleaseRoute`.
    pub fn retire_step_with_finalized(&self) -> Result<(bool, Option<DatasetId>)> {
        let _mutation = self.mutation.lock();
        let (keys, _) = self.records.list(RETIRE_RECORD_PREFIX, None, 1)?;
        let Some(key) = keys.first() else {
            return Ok((false, None));
        };
        let Some(bytes) = self.records.load(key)? else {
            return Ok((false, None));
        };
        let mut retired: RetiredRecord = decode(&bytes)?;
        let ds = DatasetId(retired.dataset);
        if retired.kind.record_key(ds.0) != *key {
            return Err(Error::corruption(
                "dataset retirement record identity mismatch",
            ));
        }
        if !retired.history_fenced
            && !matches!(
                retired.phase,
                RetirePhase::FenceHistory | RetirePhase::DropHistoryPins
            )
        {
            // Older pending records did not establish the dataset history fence.
            retired.phase = RetirePhase::FenceHistory;
        }
        let owner = match retired.owner_shard {
            Some(id) => Arc::clone(
                &self
                    .microstore_router
                    .shard_by_id(id)
                    .ok_or(Error::NotFound)?
                    .owner,
            ),
            None => self.owning_owner(ds)?,
        };
        owner.runtime().require_writable()?;
        let pool = owner.pool();

        match retired.phase {
            RetirePhase::FenceHistory => {
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                if self.root_nfs_dataset != Some(ds.0) {
                    retired.owner_shard = Some(
                        self.microstore_router
                            .shard_for_dataset_healthy(ds)?
                            .shard_id,
                    );
                }
                retired.phase = RetirePhase::DropHistoryPins;
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::DropHistoryPins => {
                let legacy_scope = retired.container_key.as_deref().and_then(|container| {
                    let (_, name) = container.split_once('/')?;
                    match retired.kind {
                        RetireKind::Bucket => Some(BranchScope::Bucket(name.to_owned())),
                        RetireKind::Share => Some(BranchScope::Namespace(name.to_owned())),
                        RetireKind::Registry => None,
                    }
                });
                // Reinstall all fences before any shard drops pins, including after a restart.
                let shards = self.microstore_router.shards();
                for shard in &*shards {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                for shard in &*shards {
                    shard.branch_store().drop_dataset_history(
                        ds,
                        retired.kind,
                        legacy_scope.as_ref(),
                    )?;
                }
                retired.history_fenced = true;
                retired.phase = RetirePhase::DrainPayload;
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::DrainPayload => {
                for shard in &*self.microstore_router.shards() {
                    if shard
                        .branch_store()
                        .purge_dataset_history_batch(ds, retired.kind)?
                        > 0
                    {
                        return Ok((true, None));
                    }
                }
                let outbox_purged = pool.purge_dataset_outbox_batch(ds, RETIRE_KV_BATCH)?;
                if outbox_purged > 0 {
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
                if retired.kind == RetireKind::Share {
                    if pool.contains_filesystem(ds)? {
                        let fs = if self.root_nfs_dataset == Some(ds.0) {
                            self.pool.filesystem(ds, false)?
                        } else {
                            self.microstore_router
                                .shard_for_dataset_healthy(ds)?
                                .filesystem(ds, false)?
                        };
                        fs.reconcile()?;
                        // The fenced dataset is no longer a live namespace. Its bounded
                        // payload drain can leave dangling directory entries across a crash;
                        // never run the live tree/orphan reaper over that partial namespace.
                        let drained = fs.drain_for_retirement_batch(RETIRE_PAYLOAD_BATCH)?;
                        if drained > 0 {
                            self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                            return Ok((true, None));
                        }
                    }
                    retired.phase = RetirePhase::PurgeMetadata;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                } else {
                    retired.phase = RetirePhase::PurgeMetadata;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                }
            }
            RetirePhase::PurgeMetadata => {
                let outbox_deleted = pool.purge_dataset_outbox_batch(ds, RETIRE_KV_BATCH)?;
                if outbox_deleted > 0 {
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
                let meta_deleted = pool.purge_dataset_metadata_batch(ds, RETIRE_KV_BATCH)?;
                if meta_deleted == 0 {
                    retired.phase =
                        if retired.kind == RetireKind::Share || pool.contains_filesystem(ds)? {
                            RetirePhase::PurgeFilesystem
                        } else {
                            RetirePhase::PurgeBlobs
                        };
                }
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::PurgeFilesystem => {
                self.remove_file_entry(ds.0);
                let fs_deleted = pool.purge_filesystem_dataset_batch(ds, RETIRE_KV_BATCH)?;
                if fs_deleted == 0 {
                    retired.phase = RetirePhase::PurgeBlobs;
                }
                self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
            }
            RetirePhase::PurgeBlobs => {
                if self.purge_retired_payload_step(pool, ds)? {
                    retired.phase = RetirePhase::Finalize;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                }
            }
            RetirePhase::Finalize => {
                self.remove_file_entry(ds.0);
                pool.evict_dataset_caches(ds);
                let residuals = pool.dataset_residual_counts(ds)?;
                if !residuals.storage_is_zero() {
                    retired.phase = RetirePhase::DrainPayload;
                    self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                    return Ok((true, None));
                }
                // The route pin stays until the counter is gone, so a failed or interrupted
                // batch below retries against the same owner regardless of current placement.
                let quota_key = quota_dataset_bytes_key(ds);
                let colocated_on_catalog_shard = Arc::ptr_eq(&owner, &self.pool);
                if !colocated_on_catalog_shard {
                    if residuals.quota_counter_present {
                        owner.runtime().delete_dataset_quota_counter(ds)?;
                    }
                    if !pool.dataset_residual_counts(ds)?.is_zero() {
                        retired.phase = RetirePhase::DrainPayload;
                        self.commit_retire(vec![put_kv(key.clone(), encode(&retired)?)])?;
                        return Ok((true, None));
                    }
                }
                let container_key = retired.container_key.take();
                retired.phase = RetirePhase::ReleaseRoute;
                let mut changes = vec![put_kv(key.clone(), encode(&retired)?)];
                if let Some(container_k) = container_key {
                    changes.push(KvMutation {
                        key: container_k,
                        condition: KvCondition::Any,
                        value: None,
                    });
                }
                #[cfg(test)]
                tests::take_finalize_failure(ds)?;
                if colocated_on_catalog_shard {
                    self.commit_retire_with_raw_deletes(changes, &[&quota_key])?;
                } else {
                    self.commit_retire(changes)?;
                }
            }
            RetirePhase::ReleaseRoute => {
                // Preserve the original owner even if route release had already committed.
                // An on-disk phase alone cannot establish local purge completion.
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .fence_dataset_history(ds, retired.kind)?;
                }
                if !self.purge_retired_payload_step(pool, ds)? {
                    return Ok((true, None));
                }
                self.microstore_router.unpin_dataset(ds)?;
                for shard in &*self.microstore_router.shards() {
                    shard
                        .branch_store()
                        .clear_dataset_history_fence(ds, retired.kind)?;
                }
                self.commit_retire(vec![KvMutation {
                    key: key.clone(),
                    condition: KvCondition::Any,
                    value: None,
                }])?;
                return Ok((true, Some(ds)));
            }
        }
        Ok((true, None))
    }

    fn purge_retired_payload_step(&self, pool: &pool::Pool, dataset: DatasetId) -> Result<bool> {
        // On any retry, operations must be gone before the first blob batch can run.
        Ok(
            pool.purge_dataset_outbox_batch(dataset, RETIRE_KV_BATCH)? == 0
                && pool.purge_dataset_metadata_batch(dataset, RETIRE_KV_BATCH)? == 0
                && pool.purge_dataset_blobs_batch(dataset, RETIRE_KV_BATCH)? == 0,
        )
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions.
    pub fn retire_all_until_done(&self, max_steps: usize) -> Result<usize> {
        Ok(self.retire_all_with_finalized(max_steps)?.0)
    }

    /// Drain all pending `retire/*` entries up to `max_steps` bounded transitions, returning
    /// `(steps, finalized_datasets)`.
    pub fn retire_all_with_finalized(&self, max_steps: usize) -> Result<(usize, Vec<DatasetId>)> {
        let mut steps = 0usize;
        let mut finalized = Vec::new();
        while steps < max_steps {
            let (advanced, maybe_ds) = self.retire_step_with_finalized()?;
            if !advanced {
                break;
            }
            if let Some(ds) = maybe_ds {
                finalized.push(ds);
            }
            steps += 1;
        }
        if steps == max_steps
            && !self
                .records
                .list(RETIRE_RECORD_PREFIX, None, 1)?
                .0
                .is_empty()
        {
            return Err(Error::ResourceExhausted(
                "dataset retirement exceeded step budget".into(),
            ));
        }
        Ok((steps, finalized))
    }
}

#[cfg(test)]
mod tests;
