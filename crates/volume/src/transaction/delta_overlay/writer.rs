//! `Store` write-admission, WAL epoch commit, and watermark-triggered flush orchestration.

use std::{path::PathBuf, sync::atomic::Ordering, time::Duration};

use model::OrderedMutexGuard;

use super::{
    DEFAULT_KV_COMMIT_TIMEOUT, DeltaOverlayState, KvOp, entry_charge, group_commit,
    soft_flush_watermark_bytes,
};
use crate::{
    Error, Limits, Result,
    device::Group,
    fault::{WritePhase, must_fence},
    transaction::{Inner, LOCK_LEVEL_DELTA_OVERLAY, Store, fenced, overlay_wal},
};

struct OverlayWriterGuard<'a> {
    inner: &'a Inner,
    active: bool,
}

impl<'a> OverlayWriterGuard<'a> {
    fn enter(inner: &'a Inner) -> Result<Self> {
        let mut admission = inner.lock_admission()?;
        if inner.fenced.load(Ordering::Acquire) {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        admission.overlay_writers += 1;
        Ok(Self {
            inner,
            active: true,
        })
    }
}

impl Drop for OverlayWriterGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut admission) = self.inner.lock_admission() {
            admission.overlay_writers -= 1;
            if admission.draining && admission.overlay_writers == 0 {
                self.inner.changed.notify_all();
            }
        } else {
            self.inner.changed.notify_all();
        }
    }
}

enum EpochBatch<'a> {
    Borrowed(&'a [KvOp<'a>]),
    Owned(Vec<group_commit::OwnedKvOp>),
}

impl Store {
    /// Open an existing `Group` and replay any un-checkpointed `overlay.wal` records (RPO=0).
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::new(Group::open(paths)?, limits)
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
        let Some(wal_bytes) = wal_bytes.filter(|&bytes| bytes <= overlay_wal::MAX_WAL_FRAME_BODY)
        else {
            return self.transaction_wait(timeout, |tx| {
                for &op in ops {
                    match op {
                        KvOp::Put(key, value) => tx.put(key, value)?,
                        KvOp::Delete(key) => tx.delete(key)?,
                    }
                }
                Ok(())
            });
        };
        let added_bytes = added_bytes.ok_or_else(crate::budget::exhausted)?;
        let _guard = OverlayWriterGuard::enter(&self.inner)?;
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
        self.inner
            .delta_overlay
            .pending_count
            .store(state.pending_ops(), Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged(), Ordering::Release);
    }

    pub(super) fn commit_overlay_epoch(&self, ops: &[KvOp<'_>], added_bytes: usize) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes)
    }

    pub(super) fn commit_owned_overlay_epoch(
        &self,
        ops: Vec<group_commit::OwnedKvOp>,
        added_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Owned(ops), added_bytes)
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
        if state.lease.resize(target_peak).is_ok() {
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
            let refreshed_peak = state
                .charged()
                .checked_add(added_bytes)
                .ok_or_else(crate::budget::exhausted)?;
            if state.lease.resize(refreshed_peak).is_ok() {
                return Ok(state);
            }
        }
        if !state.is_empty() {
            self.flush_overlay_state(&mut state)?;
            state.lease.resize(added_bytes)?;
        } else {
            state.lease.resize(target_peak)?;
        }
        Ok(state)
    }

    fn commit_overlay_epoch_inner(&self, batch: EpochBatch<'_>, added_bytes: usize) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let mut state = self.ensure_epoch_lease(state, added_bytes)?;

        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) => state.wal.append_batch(ops),
            EpochBatch::Owned(ops) => {
                let wal_ops: Vec<KvOp<'_>> =
                    ops.iter().map(group_commit::OwnedKvOp::as_op).collect();
                state.wal.append_batch(&wal_ops)
            }
        };
        if let Err(error) = wal_res {
            let charged = state.charged();
            let _ = state.lease.resize(charged);
            // Definite rejections precede the first WAL byte; any other failure may
            // have left a frame that recovery would replay.
            if must_fence(&error, WritePhase::Staged) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }

        match batch {
            EpochBatch::Borrowed(ops) => state.apply_in_memory(ops),
            EpochBatch::Owned(ops) => state.apply_owned_batch(ops),
        }
        self.publish_overlay_state(&state);

        // Published: the epoch is durable in the WAL and visible to readers, so
        // its outcome is settled. Flushing it into the tree is maintenance that
        // recovery or the next epoch repeats; a failure there must not report
        // the durable write as rejected. A flush failure that leaves memory, WAL
        // and tree out of step fences the Store itself.
        let _deferred = self.maintain_published_epoch(state);
        Ok(())
    }

    /// Return the lease to the published charge, notify background flusher at the 75% soft
    /// watermark, and enforce synchronous backpressure flush only at the 100% hard threshold.
    fn maintain_published_epoch<'a>(
        &'a self,
        mut state: OrderedMutexGuard<'a, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    ) -> Result<()> {
        let charged = state.charged();
        state.lease.resize(charged)?;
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
        Ok(state.wal.path().to_path_buf())
    }
}
