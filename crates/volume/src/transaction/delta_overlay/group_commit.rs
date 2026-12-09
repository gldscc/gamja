//! Epoch-coalescing group commit pipeline for `OverlayWal`.

#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fence for group commit.
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicUsize, Ordering},
};

use super::{KvCommitFailure, KvOp};
use crate::{
    Error, Limits, Result,
    transaction::{Inner, Store, fenced, lock_error, overlay_wal::MAX_WAL_FRAME_BODY},
};

/// Contiguous byte-arena batch holding all coalesced `KvOp` payloads in a single
/// `Vec<u8>` buffer alongside compact `(key_len, val_len, is_put)` slice descriptors (`SF-61`).
#[derive(Default)]
pub(super) struct ArenaBatch {
    pub(super) arena: Vec<u8>,
    pub(super) slices: Vec<(u32, u32, bool)>,
    pub(super) pending_batches: usize,
    pub(super) has_control: bool,
}

impl ArenaBatch {
    pub(super) fn is_empty(&self) -> bool {
        self.slices.is_empty()
    }

    pub(super) fn op_count(&self) -> usize {
        self.slices.len()
    }

    pub(super) fn push_ops(&mut self, ops: &[KvOp<'_>]) -> Result<()> {
        self.slices.reserve(ops.len());
        let additional: usize = ops
            .iter()
            .map(|op| op.key().len() + op.value().map_or(0, <[u8]>::len))
            .sum();
        self.arena.reserve(additional);
        for &op in ops {
            let key = op.key();
            let key_len = u32::try_from(key.len())
                .map_err(|_| Error::InvalidArgument("kv key exceeds u32".into()))?;
            self.arena.extend_from_slice(key);
            match op.value() {
                Some(value) => {
                    let val_len = u32::try_from(value.len())
                        .map_err(|_| Error::InvalidArgument("kv value exceeds u32".into()))?;
                    self.arena.extend_from_slice(value);
                    self.slices.push((key_len, val_len, true));
                }
                None => self.slices.push((key_len, 0, false)),
            }
        }
        self.pending_batches = self.pending_batches.saturating_add(1);
        Ok(())
    }

    pub(super) fn iter_ops(&self) -> impl Iterator<Item = KvOp<'_>> + '_ {
        let mut pos = 0usize;
        self.slices.iter().map(move |&(klen, vlen, is_put)| {
            let k_end = pos + klen as usize;
            let key = &self.arena[pos..k_end];
            if is_put {
                let v_end = k_end + vlen as usize;
                let val = &self.arena[k_end..v_end];
                pos = v_end;
                KvOp::Put(key, val)
            } else {
                pos = k_end;
                KvOp::Delete(key)
            }
        })
    }
}

struct EpochSignal {
    outcome: parking_lot::Mutex<Option<std::result::Result<(), KvCommitFailure>>>,
}

impl EpochSignal {
    fn new() -> Self {
        Self {
            outcome: parking_lot::Mutex::new(None),
        }
    }

    fn set_result(&self, res: &std::result::Result<(), KvCommitFailure>) {
        let encoded = match res {
            Ok(()) => Ok(()),
            // Waiters observe exactly what the leader observed: both the error and
            // whether this epoch may have reached the WAL durability boundary.
            Err(failure) => Err(failure.duplicate()),
        };
        let mut guard = self.outcome.lock();
        *guard = Some(encoded);
    }

    fn try_get(&self) -> Option<std::result::Result<(), KvCommitFailure>> {
        let guard = self.outcome.lock();
        guard.as_ref().map(|r| match r {
            Ok(()) => Ok(()),
            Err(failure) => Err(failure.duplicate()),
        })
    }
}

struct GroupQueue {
    leader_active: bool,
    pending: ArenaBatch,
    pending_added_bytes: usize,
    pending_wal_bytes: usize,
    pending_signal: Arc<EpochSignal>,
}

/// Leaf-locked group commit queue that coalesces concurrent `KvOp` writers into
/// a single contiguous `OverlayWal` frame and single durable `sync_data` per epoch.
pub(super) struct GroupCommitter {
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    queue: Mutex<GroupQueue>,
    leader_cv: Condvar,
    space_cv: Condvar,
    max_group_bytes: usize,
    max_group_ops: AtomicUsize,
}

impl GroupCommitter {
    pub(super) fn new(limits: &Limits) -> Self {
        let max_group_bytes = (limits.memory_bytes / 16).clamp(16 * 1024, 4 * 1024 * 1024);
        let max_group_ops = limits.max_write_operations.max(64);
        Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            queue: Mutex::new(GroupQueue {
                leader_active: false,
                pending: ArenaBatch::default(),
                pending_added_bytes: 0,
                pending_wal_bytes: 0,
                pending_signal: Arc::new(EpochSignal::new()),
            }),
            leader_cv: Condvar::new(),
            space_cv: Condvar::new(),
            max_group_bytes,
            max_group_ops: AtomicUsize::new(max_group_ops),
        }
    }

    pub(super) fn set_max_group_ops(&self, max_ops: usize) {
        self.max_group_ops.store(max_ops.max(1), Ordering::Relaxed);
    }

    pub(super) fn max_group_ops(&self) -> usize {
        self.max_group_ops.load(Ordering::Relaxed)
    }

    fn lock_queue(&self, inner: &Inner) -> Result<MutexGuard<'_, GroupQueue>> {
        self.queue.lock().map_err(|_| {
            inner.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(super) fn submit(
        &self,
        store: &Store,
        ops: &[KvOp<'_>],
        added_bytes: usize,
        wal_bytes: usize,
    ) -> std::result::Result<(), KvCommitFailure> {
        if wal_bytes > MAX_WAL_FRAME_BODY {
            return Err(KvCommitFailure::RejectedBeforeDurability(
                Error::InvalidArgument("delta overlay WAL batch exceeds frame limit".into()),
            ));
        }
        let mut queue = self
            .lock_queue(&store.inner)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        if !queue.leader_active && queue.pending.is_empty() {
            queue.leader_active = true;
            drop(queue);
            let mut guard = LeaderGuard {
                committer: self,
                inner: &store.inner,
                signal: None,
            };
            let res = store.commit_overlay_epoch(ops, added_bytes);
            guard.finish(&res);
            return res;
        }
        let max_ops = self.max_group_ops.load(Ordering::Relaxed);
        while !queue.pending.is_empty()
            && (queue.pending_wal_bytes.saturating_add(wal_bytes) > MAX_WAL_FRAME_BODY
                || queue.pending_added_bytes.saturating_add(added_bytes) > self.max_group_bytes
                || queue.pending.op_count().saturating_add(ops.len()) > max_ops)
        {
            if store.is_fenced() {
                return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
            }
            queue = self.space_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                KvCommitFailure::RejectedBeforeDurability(lock_error())
            })?;
        }
        if store.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }

        let signal = Arc::clone(&queue.pending_signal);
        queue
            .pending
            .push_ops(ops)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        queue.pending.has_control |= model::io::current() == model::io::Class::Control;
        queue.pending_added_bytes = queue.pending_added_bytes.saturating_add(added_bytes);
        queue.pending_wal_bytes = queue.pending_wal_bytes.saturating_add(wal_bytes);

        loop {
            if let Some(done) = signal.try_get() {
                return done;
            }
            if !queue.leader_active {
                queue.leader_active = true;
                let batch = std::mem::take(&mut queue.pending);
                let total_added_bytes = std::mem::take(&mut queue.pending_added_bytes);
                let total_wal_bytes = std::mem::take(&mut queue.pending_wal_bytes);
                let epoch_signal =
                    std::mem::replace(&mut queue.pending_signal, Arc::new(EpochSignal::new()));
                self.space_cv.notify_all();
                drop(queue);

                let mut guard = LeaderGuard {
                    committer: self,
                    inner: &store.inner,
                    signal: Some(epoch_signal),
                };
                let is_control = batch.has_control;
                let res = if is_control {
                    model::io::with_class(model::io::Class::Control, || {
                        store.commit_arena_overlay_epoch(batch, total_added_bytes, total_wal_bytes)
                    })
                } else {
                    store.commit_arena_overlay_epoch(batch, total_added_bytes, total_wal_bytes)
                };
                guard.finish(&res);
                return res;
            }
            queue = self.leader_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                KvCommitFailure::MayBeDurable(lock_error())
            })?;
        }
    }

    #[cfg(test)]
    pub(super) fn is_leader_active(&self) -> bool {
        self.queue.lock().map(|q| q.leader_active).unwrap_or(false)
    }

    #[cfg(test)]
    pub(super) fn pending_batches(&self) -> usize {
        self.queue
            .lock()
            .map(|q| q.pending.pending_batches)
            .unwrap_or(0)
    }
}

struct LeaderGuard<'a> {
    committer: &'a GroupCommitter,
    inner: &'a Inner,
    signal: Option<Arc<EpochSignal>>,
}

impl LeaderGuard<'_> {
    fn finish(&mut self, res: &std::result::Result<(), KvCommitFailure>) {
        if let Some(sig) = self.signal.take() {
            sig.set_result(res);
        }
        let mut queue = match self.committer.queue.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.inner.fenced.store(true, Ordering::Release);
                poisoned.into_inner()
            }
        };
        queue.leader_active = false;
        self.committer.leader_cv.notify_all();
        self.committer.space_cv.notify_all();
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(sig) = self.signal.take() {
            self.inner.fenced.store(true, Ordering::Release);
            sig.set_result(&Err(KvCommitFailure::MayBeDurable(fenced())));
            let mut queue = self
                .committer
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        } else if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
            let mut queue = self
                .committer
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ErrorKind;

    #[test]
    fn waiters_observe_exactly_the_leaders_failure() {
        let failures = [
            Error::InvalidArgument("invalid".into()),
            Error::NotFound,
            Error::Conflict("conflict".into()),
            Error::Corruption("corrupt".into()),
            Error::ResourceExhausted("exhausted".into()),
            Error::OutcomeUnknown("unknown".into()),
            Error::Io(std::io::Error::other("io")),
            Error::backend_message("backend"),
            Error::Unauthorized,
        ];
        let kinds: Vec<_> = failures.iter().map(Error::kind).collect();
        assert_eq!(kinds, ErrorKind::ALL.to_vec());
        for leader in failures {
            for may_be_durable in [false, true] {
                let signal = EpochSignal::new();
                let failure = if may_be_durable {
                    KvCommitFailure::MayBeDurable(leader.duplicate())
                } else {
                    KvCommitFailure::RejectedBeforeDurability(leader.duplicate())
                };
                signal.set_result(&Err(failure));
                for _ in 0..2 {
                    let waiter = signal.try_get().expect("settled").expect_err("failed");
                    assert_eq!(waiter.may_be_durable(), may_be_durable);
                    assert_eq!(waiter.error().kind(), leader.kind());
                    assert_eq!(waiter.error().to_string(), leader.to_string());
                }
            }
        }
    }
}
