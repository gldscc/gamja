//! `Store` write-admission, WAL epoch commit, and watermark-triggered flush orchestration.

use std::{path::PathBuf, sync::atomic::Ordering};

use super::{
    DeltaOverlayState, OverlayOp, entry_charge, group_commit, proactive_step_bytes,
    soft_flush_watermark_bytes,
};
use crate::{
    Error, Limits, Result,
    device::Group,
    transaction::{Inner, Store, fenced, overlay_wal},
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
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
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
    Borrowed(&'a [OverlayOp<'a>]),
    Owned(Vec<group_commit::OwnedOverlayOp>),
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
                "overlay flush threshold must be nonzero",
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

    pub fn put_overlay(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.apply_overlay_batch(&[OverlayOp::Put(key, value)])
    }

    pub fn delete_overlay(&self, key: &[u8]) -> Result<()> {
        self.apply_overlay_batch(&[OverlayOp::Delete(key)])
    }

    pub fn apply_overlay_batch(&self, ops: &[OverlayOp<'_>]) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if ops.is_empty() {
            return Ok(());
        }
        let mut added_bytes = 0usize;
        let mut wal_bytes = 0usize;
        for &op in ops {
            op.validate()?;
            added_bytes = added_bytes
                .checked_add(entry_charge(op.key().len(), op.value()))
                .ok_or_else(crate::budget::exhausted)?;
            wal_bytes = wal_bytes
                .checked_add(overlay_wal::wal_op_bytes(op).ok_or(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit",
                ))?)
                .ok_or(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit",
                ))?;
        }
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
            .store(state.unique_entries, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(state.charged, Ordering::Release);
    }

    pub(super) fn commit_overlay_epoch(
        &self,
        ops: &[OverlayOp<'_>],
        added_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Borrowed(ops), added_bytes)
    }

    pub(super) fn commit_owned_overlay_epoch(
        &self,
        ops: Vec<group_commit::OwnedOverlayOp>,
        added_bytes: usize,
    ) -> Result<()> {
        self.commit_overlay_epoch_inner(EpochBatch::Owned(ops), added_bytes)
    }

    fn commit_overlay_epoch_inner(&self, batch: EpochBatch<'_>, added_bytes: usize) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let target_peak = state
            .charged
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        if state.lease.resize(target_peak).is_err() {
            if !state.is_empty() {
                self.flush_overlay_state(&mut state)?;
                state.lease.resize(added_bytes)?;
            } else {
                state.lease.resize(target_peak)?;
            }
        }

        let wal_res = match &batch {
            EpochBatch::Borrowed(ops) => state.wal.append_batch(ops),
            EpochBatch::Owned(ops) => {
                let wal_ops: Vec<OverlayOp<'_>> = ops
                    .iter()
                    .map(group_commit::OwnedOverlayOp::as_op)
                    .collect();
                state.wal.append_batch(&wal_ops)
            }
        };
        if let Err(error) = wal_res {
            let charged = state.charged;
            let _ = state.lease.resize(charged);
            if matches!(error, Error::Io(_) | Error::Corruption(_)) {
                self.inner.fenced.store(true, Ordering::Release);
            }
            return Err(error);
        }

        match batch {
            EpochBatch::Borrowed(ops) => state.apply_in_memory(ops),
            EpochBatch::Owned(ops) => state.apply_owned_batch(ops),
        }
        let charged = state.charged;
        state.lease.resize(charged)?;
        self.publish_overlay_state(&state);

        let threshold = self.overlay_flush_threshold_bytes();
        let soft_watermark = soft_flush_watermark_bytes(threshold);
        if state.charged >= threshold {
            self.flush_overlay_state(&mut state)?;
        } else if state.charged >= soft_watermark || state.proactive_draining {
            state.proactive_draining = true;
            let step_bytes = proactive_step_bytes(threshold, added_bytes);
            self.flush_overlay_chunk_proactive(&mut state, step_bytes)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn overlay_wal_path(&self) -> Result<PathBuf> {
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        Ok(state.wal.path().to_path_buf())
    }
}
