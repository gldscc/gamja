//! Epoch-coalescing group commit pipeline for `OverlayWal`.

#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fence for group commit.
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, atomic::Ordering};

use super::KvOp;
use crate::{
    Error, Limits, Result,
    transaction::{Inner, Store, fenced, lock_error, overlay_wal::MAX_WAL_FRAME_BODY},
};

pub(super) struct OwnedKvOp {
    pub(super) key: Arc<[u8]>,
    pub(super) value: Option<Arc<[u8]>>,
}

impl OwnedKvOp {
    pub(super) fn from_op(op: KvOp<'_>) -> Self {
        match op {
            KvOp::Put(key, value) => Self {
                key: Arc::from(key),
                value: Some(Arc::from(value)),
            },
            KvOp::Delete(key) => Self {
                key: Arc::from(key),
                value: None,
            },
        }
    }

    pub(super) fn as_op(&self) -> KvOp<'_> {
        match &self.value {
            Some(value) => KvOp::Put(&self.key, value),
            None => KvOp::Delete(&self.key),
        }
    }
}

struct EpochSignal {
    outcome: parking_lot::Mutex<Option<Result<()>>>,
}

impl EpochSignal {
    fn new() -> Self {
        Self {
            outcome: parking_lot::Mutex::new(None),
        }
    }

    fn set_result(&self, res: &Result<()>) {
        let encoded = match res {
            Ok(()) => Ok(()),
            // Waiters observe exactly what the leader observed: the leader's commit
            // already applied the fence policy to this failure, so no rewrite is
            // needed for fencing and any rewrite would only diverge their decisions.
            Err(err) => Err(err.duplicate()),
        };
        let mut guard = self.outcome.lock();
        *guard = Some(encoded);
    }

    fn try_get(&self) -> Option<Result<()>> {
        let guard = self.outcome.lock();
        guard.as_ref().map(|r| match r {
            Ok(()) => Ok(()),
            Err(err) => Err(err.duplicate()),
        })
    }
}

struct PendingBatch {
    ops: Vec<OwnedKvOp>,
}

struct GroupQueue {
    leader_active: bool,
    pending: Vec<PendingBatch>,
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
}

impl GroupCommitter {
    pub(super) fn new(limits: &Limits) -> Self {
        let max_group_bytes = (limits.memory_bytes / 16).clamp(16 * 1024, 4 * 1024 * 1024);
        Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            queue: Mutex::new(GroupQueue {
                leader_active: false,
                pending: Vec::new(),
                pending_added_bytes: 0,
                pending_wal_bytes: 0,
                pending_signal: Arc::new(EpochSignal::new()),
            }),
            leader_cv: Condvar::new(),
            space_cv: Condvar::new(),
            max_group_bytes,
        }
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
    ) -> Result<()> {
        if wal_bytes > MAX_WAL_FRAME_BODY {
            return Err(Error::InvalidArgument(
                "delta overlay WAL batch exceeds frame limit".into(),
            ));
        }
        let mut queue = self.lock_queue(&store.inner)?;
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
        drop(queue);

        let owned_ops: Vec<OwnedKvOp> = ops.iter().copied().map(OwnedKvOp::from_op).collect();
        let mut queue = self.lock_queue(&store.inner)?;
        while !queue.pending.is_empty()
            && (queue.pending_wal_bytes.saturating_add(wal_bytes) > MAX_WAL_FRAME_BODY
                || queue.pending_added_bytes.saturating_add(added_bytes) > self.max_group_bytes)
        {
            if store.is_fenced() {
                return Err(fenced());
            }
            queue = self.space_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                lock_error()
            })?;
        }
        if store.is_fenced() {
            return Err(fenced());
        }

        let signal = Arc::clone(&queue.pending_signal);
        queue.pending.push(PendingBatch { ops: owned_ops });
        queue.pending_added_bytes = queue.pending_added_bytes.saturating_add(added_bytes);
        queue.pending_wal_bytes = queue.pending_wal_bytes.saturating_add(wal_bytes);

        loop {
            if let Some(done) = signal.try_get() {
                return done;
            }
            if !queue.leader_active {
                queue.leader_active = true;
                let batches = std::mem::take(&mut queue.pending);
                let total_added_bytes = std::mem::take(&mut queue.pending_added_bytes);
                queue.pending_wal_bytes = 0;
                let epoch_signal =
                    std::mem::replace(&mut queue.pending_signal, Arc::new(EpochSignal::new()));
                self.space_cv.notify_all();
                drop(queue);

                let mut guard = LeaderGuard {
                    committer: self,
                    inner: &store.inner,
                    signal: Some(epoch_signal),
                };
                let coalesced = if batches.len() == 1 {
                    batches.into_iter().next().map_or_else(Vec::new, |b| b.ops)
                } else {
                    let total_ops: usize = batches.iter().map(|b| b.ops.len()).sum();
                    let mut coalesced = Vec::with_capacity(total_ops);
                    for mut batch in batches {
                        coalesced.append(&mut batch.ops);
                    }
                    coalesced
                };
                let res = store.commit_owned_overlay_epoch(coalesced, total_added_bytes);
                guard.finish(&res);
                return res;
            }
            queue = self.leader_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                lock_error()
            })?;
        }
    }

    #[cfg(test)]
    pub(super) fn is_leader_active(&self) -> bool {
        self.queue.lock().map(|q| q.leader_active).unwrap_or(false)
    }

    #[cfg(test)]
    pub(super) fn pending_batches(&self) -> usize {
        self.queue.lock().map(|q| q.pending.len()).unwrap_or(0)
    }
}

struct LeaderGuard<'a> {
    committer: &'a GroupCommitter,
    inner: &'a Inner,
    signal: Option<Arc<EpochSignal>>,
}

impl LeaderGuard<'_> {
    fn finish(&mut self, res: &Result<()>) {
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
            sig.set_result(&Err(fenced()));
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
            let signal = EpochSignal::new();
            signal.set_result(&Err(leader.duplicate()));
            for _ in 0..2 {
                let waiter = signal.try_get().expect("settled").expect_err("failed");
                assert_eq!(waiter.kind(), leader.kind());
                assert_eq!(waiter.to_string(), leader.to_string());
            }
        }
    }
}
