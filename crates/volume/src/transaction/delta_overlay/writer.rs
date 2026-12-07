//! `Store` write-admission, WAL epoch commit, and watermark-triggered flush orchestration.

use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use model::OrderedMutexGuard;

use super::{
    DEFAULT_KV_COMMIT_TIMEOUT, DeltaOverlayState, KvOp, entry_charge, group_commit,
    soft_flush_watermark_bytes,
};
use crate::{
    Error, Limits, Result,
    device::Group,
    fault::{WritePhase, must_fence},
    transaction::{
        LOCK_LEVEL_DELTA_OVERLAY, OverlayWriteGuard, Store, Transaction, fenced, lock_error,
        overlay_wal,
    },
};

fn apply_kv_ops_to_transaction(tx: &mut Transaction<'_>, ops: &[KvOp<'_>]) -> Result<()> {
    for &op in ops {
        match op {
            KvOp::Put(key, value) => tx.put(key, value)?,
            KvOp::Delete(key) => tx.delete(key)?,
        }
    }
    Ok(())
}

fn validate_and_measure_ops(ops: &[KvOp<'_>]) -> Result<(usize, Option<usize>)> {
    let mut added_bytes = Some(0usize);
    let mut wal_bytes = Some(0usize);
    for &op in ops {
        op.validate()?;
        added_bytes = added_bytes
            .and_then(|total| total.checked_add(entry_charge(op.key().len(), op.value())));
        wal_bytes = wal_bytes.and_then(|total| {
            overlay_wal::wal_op_bytes(op).and_then(|op_len| total.checked_add(op_len))
        });
    }
    let added_bytes = added_bytes.ok_or_else(crate::budget::exhausted)?;
    let wal_bytes = wal_bytes.filter(|&bytes| bytes <= overlay_wal::MAX_WAL_FRAME_BODY);
    Ok((added_bytes, wal_bytes))
}

impl<'a> OverlayWriteGuard<'a> {
    /// Commits staged KV operations using this active overlay session guard (without re-waiting
    /// on CoW writers), transparently upgrading to an exclusive CoW `Transaction` when the batch
    /// exceeds [`overlay_wal::MAX_WAL_FRAME_BODY`].
    pub fn commit_kv_ops(mut self, ops: &[KvOp<'_>], timeout: Duration) -> Result<()> {
        if self.store.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        if self.store.inner.reserve_exhausted.load(Ordering::Acquire) {
            return Err(Error::segment_reserve_exhausted());
        }
        if !self.store.inner.delta_overlay.is_wal_enabled() {
            for &op in ops {
                op.validate()?;
            }
            return self.upgrade_and_commit_oversized(ops, timeout);
        }
        let (added_bytes, wal_bytes) = validate_and_measure_ops(ops)?;
        if let Some(wal_bytes) = wal_bytes {
            return self.store.inner.delta_overlay.group_committer.submit(
                self.store,
                ops,
                added_bytes,
                wal_bytes,
            );
        }
        self.upgrade_and_commit_oversized(ops, timeout)
    }

    fn upgrade_and_commit_oversized(&mut self, ops: &[KvOp<'_>], timeout: Duration) -> Result<()> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("writer timeout overflow".into()))?;
        let tx = {
            let _pause = self
                .store
                .inner
                .delta_overlay
                .bg_flush
                .pause_and_wait(&self.store.inner)?;
            let Some(permit) = self
                .store
                .wait_cow_writer_for_overlay_upgrade(&mut self.active, deadline)?
            else {
                drop(_pause);
                let remaining = deadline.saturating_duration_since(Instant::now());
                return self
                    .store
                    .transaction_wait(remaining, |tx| apply_kv_ops_to_transaction(tx, ops));
            };
            self.store.flush_delta_overlay_under_writer(false)?;
            self.store.write_with_permit(permit)?
        };
        Store::finish_transaction(
            tx,
            |tx| apply_kv_ops_to_transaction(tx, ops),
            Transaction::commit,
        )
    }
}

enum EpochBatch<'a> {
    Borrowed(&'a [KvOp<'a>]),
    Arena {
        batch: group_commit::ArenaBatch,
        wal_bytes: usize,
    },
}

impl Store {
    /// Open an existing `Group` and replay any un-checkpointed `overlay.wal` records (RPO=0).
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::new(Group::open(paths)?, limits)
    }

    /// Open an existing `Group` with an explicit sidecar `wal_dir` (required for RPO=0 WAL
    /// on raw NVMe block devices where `!is_image`) and replay any un-checkpointed WAL records.
    pub fn open_with_wal_dir(
        paths: &[PathBuf],
        limits: Limits,
        wal_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::new_with_wal_dir(Group::open(paths)?, limits, wal_dir)
    }

    /// Attach a sidecar WAL directory to an already-open `Store` (e.g. `Pool::open_store` on
    /// raw block devices), replaying any un-checkpointed frames from `wal_dir`.
    pub fn attach_overlay_wal_dir(&self, wal_dir: &Path) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let (control_path, is_image) = {
            let group = self.inner.lock_group()?;
            let (p, img, _) = group.control_device_info();
            (p.to_path_buf(), img)
        };
        if is_image {
            return Ok(());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        if state.wal.is_enabled() {
            self.inner.delta_overlay.set_wal_enabled(true);
            return Ok(());
        }
        let recovered = state.wal.attach_wal_dir(&control_path, false, wal_dir)?;
        if !recovered.is_empty() {
            let mut added = 0usize;
            for (k, v) in &recovered {
                added = added
                    .checked_add(entry_charge(k.len(), v.as_deref()))
                    .ok_or_else(crate::budget::exhausted)?;
            }
            let target = state
                .charged()
                .checked_add(added)
                .ok_or_else(crate::budget::exhausted)?;
            let fits_lease = state.resize_lease_bytes(target).is_ok();
            let threshold = self.overlay_flush_threshold_bytes();
            if fits_lease && target < threshold {
                state.apply_in_memory_iter(recovered.iter().map(|(k, v)| match v {
                    Some(val) => KvOp::Put(k.as_slice(), val.as_slice()),
                    None => KvOp::Delete(k.as_slice()),
                }));
                self.publish_overlay_state(&state);
            } else {
                drop(state);
                self.transaction_wait(DEFAULT_KV_COMMIT_TIMEOUT, |tx| {
                    for (k, v) in &recovered {
                        match v {
                            Some(val) => tx.put(k, val)?,
                            None => tx.delete(k)?,
                        }
                    }
                    Ok(())
                })?;
                let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
                if let Err(err) = state.wal.checkpoint() {
                    if must_fence(&err, WritePhase::Published) {
                        self.inner.fenced.store(true, Ordering::Release);
                    }
                    return Err(Error::OutcomeUnknown(
                        format!("attached WAL checkpoint failed: {err}").into(),
                    ));
                }
            }
        }
        self.inner.delta_overlay.set_wal_enabled(true);
        Ok(())
    }

    pub fn set_wal_group_commit_max(&self, max_ops: usize) -> Result<()> {
        if max_ops == 0 {
            return Err(Error::InvalidArgument(
                "wal_group_commit_max must be nonzero".into(),
            ));
        }
        self.inner
            .delta_overlay
            .group_committer
            .set_max_group_ops(max_ops);
        Ok(())
    }

    pub fn overlay_flush_threshold_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .load(Ordering::Relaxed)
    }

    pub fn overlay_soft_watermark_bytes(&self) -> usize {
        soft_flush_watermark_bytes(self.overlay_flush_threshold_bytes())
    }

    pub fn set_overlay_flush_threshold_bytes(&self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Err(Error::InvalidArgument(
                "overlay flush threshold must be nonzero".into(),
            ));
        }
        self.inner
            .delta_overlay
            .flush_threshold_bytes
            .store(bytes, Ordering::Relaxed);
        Ok(())
    }

    pub fn overlay_pending_ops(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_count
            .load(Ordering::Acquire)
    }

    pub fn overlay_pending_bytes(&self) -> usize {
        self.inner
            .delta_overlay
            .pending_bytes
            .load(Ordering::Acquire)
    }

    /// Commit a single key-value put through the canonical [`Store::commit_kv_ops`] path.
    pub fn put_kv(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.commit_kv_ops(&[KvOp::Put(key, value)], DEFAULT_KV_COMMIT_TIMEOUT)
    }

    /// Commit a single key deletion through the canonical [`Store::commit_kv_ops`] path.
    pub fn delete_kv(&self, key: &[u8]) -> Result<()> {
        self.commit_kv_ops(&[KvOp::Delete(key)], DEFAULT_KV_COMMIT_TIMEOUT)
    }

    /// Acquires a shared WAL overlay session guard, waiting while an exclusive CoW
    /// `Transaction` writer is active or waiting so WAL overlay sessions never starve CoW
    /// writers or race with them.
    pub fn begin_overlay_write_wait(&self, timeout: Duration) -> Result<OverlayWriteGuard<'_>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument(
                "overlay writer timeout overflow".into(),
            ))?;
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if !admission.exclusive_cow_writer && admission.cow_waiters == 0 {
            admission.overlay_writers += 1;
            return Ok(OverlayWriteGuard {
                store: self,
                active: true,
            });
        }
        admission.overlay_waiters += 1;
        loop {
            let error = if admission.is_closed() {
                Some(Error::ResourceExhausted("raw store is draining".into()))
            } else if self.is_fenced() {
                Some(fenced())
            } else {
                None
            };
            if let Some(error) = error {
                admission.overlay_waiters -= 1;
                if admission.draining {
                    self.inner.changed.notify_all();
                }
                return Err(error);
            }
            if !admission.exclusive_cow_writer && admission.cow_waiters == 0 {
                admission.overlay_waiters -= 1;
                admission.overlay_writers += 1;
                return Ok(OverlayWriteGuard {
                    store: self,
                    active: true,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                admission.overlay_waiters -= 1;
                if admission.draining {
                    self.inner.changed.notify_all();
                }
                return Err(Self::raw_writer_contention(Self::RAW_WRITER_WAIT_TIMED_OUT));
            }
            let waited = admission
                .wait_timeout(&self.inner.changed, remaining)
                .map_err(|_| {
                    self.inner.fenced.store(true, Ordering::Release);
                    lock_error()
                })?;
            admission = waited.0;
        }
    }

    /// Commits pure KV mutations under a caller-held [`OverlayWriteGuard`] without re-waiting
    /// on queued CoW writers.
    pub fn commit_kv_ops_with_guard(
        &self,
        guard: &OverlayWriteGuard<'_>,
        ops: &[KvOp<'_>],
        _timeout: Duration,
    ) -> Result<()> {
        if !guard.active || !std::ptr::eq(guard.store.inner.as_ref(), self.inner.as_ref()) {
            return Err(Error::InvalidArgument(
                "overlay write guard belongs to another owner or is inactive".into(),
            ));
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        if self.inner.reserve_exhausted.load(Ordering::Acquire) {
            return Err(Error::segment_reserve_exhausted());
        }
        let (added_bytes, wal_bytes) = validate_and_measure_ops(ops)?;
        let Some(wal_bytes) = wal_bytes else {
            return Err(Error::InvalidArgument(
                "oversized WAL batch requires OverlayWriteGuard::commit_kv_ops".into(),
            ));
        };
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, added_bytes, wal_bytes)
    }

    /// Canonical SSOT commit entry point for pure KV mutations.
    ///
    /// Batches within [`overlay_wal::MAX_WAL_FRAME_BODY`] commit via the RPO=0 delta overlay WAL
    /// and coalesced `GroupCommitter` (one `sync_data` per epoch). Larger batches transparently
    /// fall back to [`Store::transaction_wait`] so callers never have to split frames manually.
    pub fn commit_kv_ops(&self, ops: &[KvOp<'_>], timeout: Duration) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        if self.inner.reserve_exhausted.load(Ordering::Acquire) {
            return Err(Error::segment_reserve_exhausted());
        }
        if !self.inner.delta_overlay.is_wal_enabled() {
            for &op in ops {
                op.validate()?;
            }
            return self.transaction_wait(timeout, |tx| apply_kv_ops_to_transaction(tx, ops));
        }
        let (added_bytes, wal_bytes) = validate_and_measure_ops(ops)?;
        let Some(wal_bytes) = wal_bytes else {
            return self.transaction_wait(timeout, |tx| apply_kv_ops_to_transaction(tx, ops));
        };
        let _guard = self.begin_overlay_write_wait(timeout)?;
        self.inner
            .delta_overlay
            .group_committer
            .submit(self, ops, added_bytes, wal_bytes)
    }

    pub(super) fn publish_overlay_state(&self, state: &DeltaOverlayState) {
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        // Publish pending_bytes before pending_count so readers observing pending_ops == 0
        // (Acquire) are guaranteed to observe pending_bytes == 0.
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged(), Ordering::Release);
        self.inner
            .delta_overlay
            .pending_count
            .store(state.pending_ops(), Ordering::Release);
    }

    pub(super) fn commit_overlay_epoch(&self, ops: &[KvOp<'_>], added_bytes: usize) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes)
    }

    pub(super) fn commit_arena_overlay_epoch(
        &self,
        batch: group_commit::ArenaBatch,
        added_bytes: usize,
        wal_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Arena { batch, wal_bytes }, added_bytes)
    }

    fn ensure_epoch_lease<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        added_bytes: usize,
    ) -> Result<OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        let target_peak = state
            .charged()
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        if state.resize_lease_bytes(target_peak).is_ok() {
            return Ok(state);
        }
        if state.flushing.is_some() {
            drop(state);
            let _pause = self
                .inner
                .delta_overlay
                .bg_flush
                .pause_and_wait(&self.inner)?;
            state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if self.is_fenced() {
                return Err(fenced());
            }
            let refreshed_peak = state
                .charged()
                .checked_add(added_bytes)
                .ok_or_else(crate::budget::exhausted)?;
            if state.resize_lease_bytes(refreshed_peak).is_ok() {
                return Ok(state);
            }
        }
        if !state.is_empty() {
            self.flush_overlay_state(&mut state)?;
        }
        let needed = state
            .charged()
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        state.resize_lease_bytes(needed)?;
        Ok(state)
    }

    fn commit_overlay_epoch_inner(&self, batch: EpochBatch<'_>, added_bytes: usize) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let mut state = self.ensure_epoch_lease(state, added_bytes)?;

        let batch_wal_bytes = match &batch {
            EpochBatch::Borrowed(ops) => ops
                .iter()
                .filter_map(|&op| overlay_wal::wal_op_bytes(op))
                .sum(),
            EpochBatch::Arena { wal_bytes, .. } => *wal_bytes,
        };
        if !state.is_empty() && state.wal.needs_ring_flush(batch_wal_bytes) {
            self.flush_overlay_state(&mut state)?;
            let needed = state
                .charged()
                .checked_add(added_bytes)
                .ok_or_else(crate::budget::exhausted)?;
            state.resize_lease_bytes(needed)?;
        }

        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) => state.wal.append_batch(ops),
            EpochBatch::Arena { batch, wal_bytes } => {
                state
                    .wal
                    .append_batch_iter(batch.iter_ops(), batch.op_count(), *wal_bytes)
            }
        };
        if let Err(error) = wal_res {
            let charged = state.charged();
            let _ = state.resize_lease_bytes(charged);
            // Definite rejections precede the first WAL byte; any other failure may
            // have left a frame that recovery would replay.
            if must_fence(&error, WritePhase::Staged) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }

        // Durability point passed: `OverlayWal::append_batch` synced this batch.
        // Publish the in-memory overlay state cleanly and never surface retryable
        // `ResourceExhausted` to callers or group-commit waiters past this point.
        let state = self.publish_durable_epoch(state, batch)?;

        // Published: the epoch is durable in the WAL and visible to readers, so
        // its outcome is settled. Flushing it into the tree is maintenance that
        // recovery or the next epoch repeats; a failure there must not report
        // the durable write as rejected. Any unrecoverable fault fences the Store.
        if let Err(err) = self.maintain_published_epoch(state)
            && must_fence(&err, WritePhase::Staged)
        {
            self.inner.fenced.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn publish_durable_epoch<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
        batch: EpochBatch<'_>,
    ) -> Result<OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        match batch {
            EpochBatch::Borrowed(ops) => state.apply_in_memory(ops),
            EpochBatch::Arena { batch, .. } => state.apply_in_memory_iter(batch.iter_ops()),
        }
        let charged = state.charged();
        let lease_res = state.resize_post_mutation_lease(charged);
        self.publish_overlay_state(&state);
        if let Err(error) = lease_res {
            if must_fence(&error, WritePhase::Published) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(Error::OutcomeUnknown(
                format!("post-WAL overlay lease adjustment failed: {error}").into(),
            ));
        }
        Ok(state)
    }

    /// Notify background flusher at the 75% soft watermark and enforce synchronous
    /// backpressure flush only at the 100% hard threshold.
    fn maintain_published_epoch<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    ) -> Result<()> {
        let charged = state.charged();
        let threshold = self.overlay_flush_threshold_bytes();
        let soft_watermark = soft_flush_watermark_bytes(threshold);
        if charged >= threshold {
            if state.flushing.is_some() {
                drop(state);
                let _pause = self
                    .inner
                    .delta_overlay
                    .bg_flush
                    .pause_and_wait(&self.inner)?;
                state = self.inner.delta_overlay.lock_state(&self.inner)?;
                if state.charged() >= threshold {
                    self.flush_overlay_state(&mut state)?;
                } else if state.charged() >= soft_watermark {
                    self.inner.delta_overlay.bg_flush.notify(&self.inner);
                }
            } else {
                self.flush_overlay_state(&mut state)?;
            }
        } else if charged >= soft_watermark {
            self.inner.delta_overlay.bg_flush.notify(&self.inner);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn overlay_wal_path(&self) -> Result<PathBuf> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.path().ok_or(Error::NotFound)?.to_path_buf())
    }
}
