//! `OverlayWriteGuard` commit orchestration and oversized-batch CoW upgrade.

use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use super::{KvCommitFailure, KvOp, entry_charge};
use crate::{
    Error, Result,
    transaction::{OverlayWriteGuard, Transaction, fenced, overlay_wal},
};

pub(super) fn apply_kv_ops_to_transaction(
    tx: &mut Transaction<'_>,
    ops: &[KvOp<'_>],
) -> Result<()> {
    for &op in ops {
        match op {
            KvOp::Put(key, value) => tx.put(key, value)?,
            KvOp::Delete(key) => tx.delete(key)?,
        }
    }
    Ok(())
}

/// Validate `ops` and measure their overlay charge and encoded WAL body. The WAL size is `None`
/// when the batch exceeds `wal_body_limit` ([`overlay_wal::max_batch_body_len`]) and must take
/// the atomic CoW path instead.
pub(super) fn validate_and_measure_ops(
    ops: &[KvOp<'_>],
    wal_body_limit: usize,
) -> Result<(usize, Option<usize>)> {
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
    let wal_bytes = wal_bytes.filter(|&bytes| bytes <= wal_body_limit);
    Ok((added_bytes, wal_bytes))
}

impl<'a> OverlayWriteGuard<'a> {
    /// Canonical per-entry staging memory charge (key + optional value + map node overhead).
    pub fn staging_entry_bytes(key_len: usize, value_len: Option<usize>) -> Result<usize> {
        super::ENTRY_OVERHEAD_BYTES
            .checked_add(key_len)
            .and_then(|bytes| bytes.checked_add(value_len.unwrap_or(0)))
            .ok_or_else(crate::budget::exhausted)
    }

    /// Bytes currently reserved in this session guard's staging memory lease.
    pub fn staging_bytes(&self) -> usize {
        self.staging_lease.bytes()
    }

    /// Resize this session guard's staging memory lease against the Volume owner's budget.
    pub fn resize_staging_lease(&mut self, bytes: usize) -> Result<()> {
        if !self.active {
            return Err(Error::InvalidArgument(
                "overlay write guard is inactive".into(),
            ));
        }
        self.staging_lease.resize(bytes)
    }

    /// Commits staged KV operations using this active overlay session guard (without re-waiting
    /// on CoW writers), transparently upgrading to an exclusive CoW `Transaction` when the batch
    /// exceeds the formatted overlay WAL lane ([`overlay_wal::max_batch_body_len`]).
    ///
    /// Preserves the exact durability boundary classification on failure via [`KvCommitFailure`]
    /// so callers with external resource rollback guards can roll back on pre-append rejection
    /// and retain resources when recovery may replay this batch.
    pub fn commit_kv_ops(
        mut self,
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> std::result::Result<(), KvCommitFailure> {
        if self.store.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }
        if ops.is_empty() {
            return Ok(());
        }
        if self.store.inner.reserve_exhausted.load(Ordering::Acquire) {
            return Err(KvCommitFailure::RejectedBeforeDurability(
                Error::segment_reserve_exhausted(),
            ));
        }
        let (added_bytes, wal_bytes) =
            validate_and_measure_ops(ops, self.store.overlay_wal_body_limit())
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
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

    fn upgrade_and_commit_oversized(
        &mut self,
        ops: &[KvOp<'_>],
        timeout: Duration,
    ) -> std::result::Result<(), KvCommitFailure> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                "writer timeout overflow".into(),
            ))
        })?;
        let mut tx = {
            let _pause = self
                .store
                .inner
                .delta_overlay
                .bg_flush
                .pause_and_wait(&self.store.inner)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            match self
                .store
                .wait_cow_writer_for_overlay_upgrade(&mut self.active, deadline)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?
            {
                Some(permit) => {
                    self.store
                        .flush_delta_overlay_under_writer(false)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?;
                    self.store
                        .write_with_permit(permit)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?
                }
                None => {
                    drop(_pause);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    self.store
                        .begin_write_wait(remaining)
                        .map_err(KvCommitFailure::RejectedBeforeDurability)?
                }
            }
        };
        if let Err(error) = apply_kv_ops_to_transaction(&mut tx, ops) {
            let _ = tx.abort();
            return Err(KvCommitFailure::RejectedBeforeDurability(error));
        }
        tx.commit().map(|_| ()).map_err(|error| {
            if matches!(error, Error::OutcomeUnknown(_)) {
                KvCommitFailure::MayBeDurable(error)
            } else {
                KvCommitFailure::RejectedBeforeDurability(error)
            }
        })
    }
}
