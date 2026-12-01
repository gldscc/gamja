//! Epoch-coalescing group commit pipeline for `OverlayWal`.

use model::MutexExt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, atomic::Ordering};

use super::OverlayOp;
use crate::{
    Error, Limits, Result,
    transaction::{Inner, Store, fenced, lock_error, overlay_wal::MAX_WAL_FRAME_BODY},
};

pub(super) struct OwnedOverlayOp {
    pub(super) key: Arc<[u8]>,
    pub(super) value: Option<Arc<[u8]>>,
}

impl OwnedOverlayOp {
    pub(super) fn from_op(op: OverlayOp<'_>) -> Self {
        match op {
            OverlayOp::Put(key, value) => Self {
                key: Arc::from(key),
                value: Some(Arc::from(value)),
            },
            OverlayOp::Delete(key) => Self {
                key: Arc::from(key),
                value: None,
            },
        }
    }

    pub(super) fn as_op(&self) -> OverlayOp<'_> {
        match &self.value {
            Some(value) => OverlayOp::Put(&self.key, value),
            None => OverlayOp::Delete(&self.key),
        }
    }
}

#[derive(Clone)]
enum EpochError {
    ResourceExhausted(String),
    InvalidArgument(&'static str),
    InvalidInput(Box<str>),
    Io(std::io::ErrorKind, String),
    Corruption(String),
    Conflict(String),
    OutcomeUnknown(String),
}

impl EpochError {
    fn from_error(error: &Error) -> Self {
        match error {
            Error::Unauthorized => Self::Conflict("unauthorized".into()),
            Error::InvalidArgument(msg) => Self::InvalidArgument(msg),
            Error::InvalidInput(msg) => Self::InvalidInput(msg.clone()),
            Error::NotFound => Self::Conflict("not found".into()),
            Error::Conflict(msg) => Self::Conflict(msg.clone()),
            Error::Corruption(msg) => Self::Corruption(msg.clone()),
            Error::ResourceExhausted(msg) => Self::ResourceExhausted(msg.clone()),
            Error::OutcomeUnknown(msg) => Self::OutcomeUnknown(msg.clone()),
            Error::Io(err) => Self::Io(err.kind(), err.to_string()),
            Error::Backend(err) => Self::OutcomeUnknown(err.to_string()),
        }
    }

    fn to_error(&self) -> Error {
        match self {
            Self::ResourceExhausted(msg) => Error::ResourceExhausted(msg.clone()),
            Self::InvalidArgument(msg) => Error::InvalidArgument(msg),
            Self::InvalidInput(msg) => Error::InvalidInput(msg.clone()),
            Self::Io(kind, msg) => Error::Io(std::io::Error::new(*kind, msg.clone())),
            Self::Corruption(msg) => Error::Corruption(msg.clone()),
            Self::Conflict(msg) => Error::Conflict(msg.clone()),
            Self::OutcomeUnknown(msg) => Error::OutcomeUnknown(msg.clone()),
        }
    }
}

struct EpochSignal {
    outcome: Mutex<Option<std::result::Result<(), EpochError>>>,
}

impl EpochSignal {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
        }
    }

    fn set_result(&self, res: &Result<()>) {
        let encoded = match res {
            Ok(()) => Ok(()),
            Err(err) => Err(EpochError::from_error(err)),
        };
        let mut guard = self.outcome.lock_or_recover();
        *guard = Some(encoded);
    }

    fn try_get(&self) -> Option<Result<()>> {
        let guard = self.outcome.lock_or_recover();
        guard.as_ref().map(|r| match r {
            Ok(()) => Ok(()),
            Err(err) => Err(err.to_error()),
        })
    }
}

struct PendingBatch {
    ops: Vec<OwnedOverlayOp>,
}

struct GroupQueue {
    leader_active: bool,
    pending: Vec<PendingBatch>,
    pending_added_bytes: usize,
    pending_wal_bytes: usize,
    pending_signal: Arc<EpochSignal>,
}

/// Leaf-locked group commit queue that coalesces concurrent `OverlayOp` writers into
/// a single contiguous `OverlayWal` frame and single durable `sync_data` per epoch.
pub(super) struct GroupCommitter {
    queue: Mutex<GroupQueue>,
    leader_cv: Condvar,
    space_cv: Condvar,
    max_group_bytes: usize,
}

impl GroupCommitter {
    pub(super) fn new(limits: &Limits) -> Self {
        let max_group_bytes = (limits.memory_bytes / 16).clamp(16 * 1024, 4 * 1024 * 1024);
        Self {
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
        ops: &[OverlayOp<'_>],
        added_bytes: usize,
        wal_bytes: usize,
    ) -> Result<()> {
        if wal_bytes > MAX_WAL_FRAME_BODY {
            return Err(Error::InvalidArgument(
                "delta overlay WAL batch exceeds frame limit",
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

        let owned_ops: Vec<OwnedOverlayOp> =
            ops.iter().copied().map(OwnedOverlayOp::from_op).collect();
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
            let mut queue = self.committer.queue.lock_or_recover();
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        } else if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
            let mut queue = self.committer.queue.lock_or_recover();
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        }
    }
}
