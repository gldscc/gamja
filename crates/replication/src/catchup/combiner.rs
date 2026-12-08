//! Bounded flat-combining group commit coordinator for [`super::CatchupLog`].
//!
//! Uncontended callers execute inline as leader with zero `OpSlot` allocation or
//! `Condvar` handoffs. Contended callers enqueue pre-encoded frames into a bounded
//! queue (`MAX_GROUP_COMMIT_BATCHES = 32`); the elected leader writes all frames per
//! segment via `write_all_vectored` and executes one `sync_data()` per segment run.

use super::{
    CatchupLog,
    log::{
        FrameCheck, OwnedEncodedFrame, SegmentAppendTarget, append_single_frame,
        classify_against_inner, commit_frames_to_segments,
    },
};
use model::{ChunkId, Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{collections::VecDeque, sync::Arc};

/// Maximum number of queued batches coalesced per group-commit epoch.
pub(super) const MAX_GROUP_COMMIT_BATCHES: usize = 32;

struct OpSlot {
    outcome: Mutex<Option<Result<()>>>,
}

impl OpSlot {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
        }
    }

    fn set_once(&self, res: Result<()>) {
        let mut guard = self.outcome.lock();
        if guard.is_none() {
            *guard = Some(res);
        }
    }

    fn try_take(&self) -> Option<Result<()>> {
        self.outcome.lock().take()
    }
}

struct PendingAppend {
    seq: u64,
    frame: OwnedEncodedFrame,
    max_evictable_order: u64,
    slot: Arc<OpSlot>,
}

struct CombinerState {
    leader_active: bool,
    next_seq: u64,
    queue: VecDeque<PendingAppend>,
    #[cfg(test)]
    panic_next_coalesced_leader: bool,
}

/// Bounded flat-combining group commit queue for [`CatchupLog`].
pub(super) struct GroupCommitter {
    state: Mutex<CombinerState>,
    queue_cv: Condvar,
    space_cv: Condvar,
}

impl GroupCommitter {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(CombinerState {
                leader_active: false,
                next_seq: 0,
                queue: VecDeque::new(),
                #[cfg(test)]
                panic_next_coalesced_leader: false,
            }),
            queue_cv: Condvar::new(),
            space_cv: Condvar::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn inject_next_coalesced_leader_panic(&self) {
        self.state.lock().panic_next_coalesced_leader = true;
    }

    #[cfg(test)]
    pub(super) fn is_leader_active(&self) -> bool {
        self.state.lock().leader_active
    }

    #[cfg(test)]
    pub(super) fn queued_len(&self) -> usize {
        self.state.lock().queue.len()
    }

    /// Acquire exclusive writer barrier on the combiner (used by Raft tail truncation).
    pub(super) fn acquire_exclusive(&self) -> LeaderGuard<'_> {
        let mut state = self.state.lock();
        while state.leader_active || !state.queue.is_empty() {
            self.queue_cv.wait(&mut state);
        }
        state.leader_active = true;
        LeaderGuard { combiner: self }
    }

    pub(super) fn submit(
        &self,
        log: &CatchupLog,
        frame: OwnedEncodedFrame,
        max_evictable_order: u64,
    ) -> Result<()> {
        {
            let mut state = self.state.lock();
            if !state.leader_active && state.queue.is_empty() {
                state.leader_active = true;
                drop(state);

                let _leader_guard = LeaderGuard { combiner: self };
                return append_single_frame(
                    log.append_target(max_evictable_order),
                    &log.inner,
                    frame.as_borrowed(),
                );
            }
        }

        let mut state = self.state.lock();
        while state.queue.len() >= MAX_GROUP_COMMIT_BATCHES {
            self.space_cv.wait(&mut state);
        }

        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        let slot = Arc::new(OpSlot::new());
        state.queue.push_back(PendingAppend {
            seq,
            frame,
            max_evictable_order,
            slot: Arc::clone(&slot),
        });

        loop {
            if let Some(res) = slot.try_take() {
                return res;
            }
            if !state.leader_active && !state.queue.is_empty() {
                state.leader_active = true;
                let batch = pop_batch(&mut state.queue);
                #[cfg(test)]
                let inject_panic = std::mem::take(&mut state.panic_next_coalesced_leader);
                self.space_cv.notify_all();
                drop(state);

                let _leader_guard = LeaderGuard { combiner: self };
                execute_coalesced_batch(
                    log,
                    batch,
                    #[cfg(test)]
                    inject_panic,
                );
                drop(_leader_guard);

                if let Some(res) = slot.try_take() {
                    return res;
                }
                state = self.state.lock();
                continue;
            }
            self.queue_cv.wait(&mut state);
        }
    }
}

/// Panic-safe RAII guard ensuring `leader_active` is always cleared and waiters
/// are woken even if the active leader unwinds due to a panic.
pub(super) struct LeaderGuard<'a> {
    combiner: &'a GroupCommitter,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.combiner.state.lock();
        state.leader_active = false;
        self.combiner.queue_cv.notify_all();
        self.combiner.space_cv.notify_all();
    }
}

/// Panic-safe guard ensuring every waiter in an in-flight batch receives an
/// explicit `OutcomeUnknown` error if the leader panics before publishing results.
struct BatchSlotGuard {
    pending_slots: Vec<Arc<OpSlot>>,
}

impl BatchSlotGuard {
    fn new(batch: &[PendingAppend]) -> Self {
        Self {
            pending_slots: batch.iter().map(|op| Arc::clone(&op.slot)).collect(),
        }
    }

    fn mark_all_notified(&mut self) {
        self.pending_slots.clear();
    }
}

impl Drop for BatchSlotGuard {
    fn drop(&mut self) {
        for slot in self.pending_slots.drain(..) {
            slot.set_once(Err(Error::outcome_unknown(
                "catchup log group commit leader panicked",
            )));
        }
    }
}

fn pop_batch(queue: &mut VecDeque<PendingAppend>) -> Vec<PendingAppend> {
    let take_n = queue.len().min(MAX_GROUP_COMMIT_BATCHES);
    let mut batch = Vec::with_capacity(take_n);
    for _ in 0..take_n {
        if let Some(item) = queue.pop_front() {
            batch.push(item);
        }
    }
    batch
}

struct WriteItem {
    frame: OwnedEncodedFrame,
    slots: Vec<Arc<OpSlot>>,
}

struct AcceptedRange {
    first_order: u64,
    last_order: u64,
    digest: ChunkId,
    write_idx: usize,
}

fn find_in_epoch_duplicate(
    accepted: &[AcceptedRange],
    first_order: u64,
    last_order: u64,
    digest: ChunkId,
) -> std::result::Result<usize, Error> {
    if let Some(entry) = accepted.iter().find(|e| e.first_order == first_order) {
        if entry.last_order == last_order && entry.digest == digest {
            return Ok(entry.write_idx);
        }
        return Err(Error::Corruption(
            "catchup log append conflicts with existing batch digest".into(),
        ));
    }
    if let Some(covering) = accepted
        .iter()
        .find(|e| e.first_order <= first_order && last_order <= e.last_order)
    {
        return Ok(covering.write_idx);
    }
    let fallback_idx = accepted.last().map_or(0, |e| e.write_idx);
    Ok(fallback_idx)
}

struct BatchPlan {
    immediate: Vec<(Arc<OpSlot>, Result<()>)>,
    to_write: Vec<WriteItem>,
    active_file: Option<std::fs::File>,
    active_tail: Option<(std::path::PathBuf, u64)>,
}

fn prepare_batch_plan(
    log: &CatchupLog,
    target: SegmentAppendTarget<'_>,
    batch: Vec<PendingAppend>,
) -> BatchPlan {
    let mut immediate = Vec::new();
    let mut to_write: Vec<WriteItem> = Vec::new();
    let mut accepted: Vec<AcceptedRange> = Vec::new();

    let mut inner = log.inner.lock();
    let mut projected_last = inner.last_order;

    for item in batch {
        let fo = item.frame.first_order;
        let lo = item.frame.last_order;
        let digest = item.frame.digest;

        if projected_last != 0 && lo <= projected_last {
            if inner.last_order != 0 && lo <= inner.last_order {
                let res = match classify_against_inner(&inner, fo, lo, digest) {
                    Ok(FrameCheck::Duplicate) => Ok(()),
                    Ok(FrameCheck::Append) => {
                        Err(Error::Corruption("unexpected inner classification".into()))
                    }
                    Err(err) => Err(err),
                };
                immediate.push((item.slot, res));
            } else {
                match find_in_epoch_duplicate(&accepted, fo, lo, digest) {
                    Ok(write_idx) => to_write[write_idx].slots.push(item.slot),
                    Err(err) => immediate.push((item.slot, Err(err))),
                }
            }
            continue;
        }

        if projected_last != 0 && fo != projected_last + 1 {
            immediate.push((
                item.slot,
                Err(Error::Conflict(
                    format!(
                        "catchup log gap: expected order {}, got {fo}",
                        projected_last + 1
                    )
                    .into(),
                )),
            ));
            continue;
        }

        let write_idx = to_write.len();
        projected_last = lo;
        accepted.push(AcceptedRange {
            first_order: fo,
            last_order: lo,
            digest,
            write_idx,
        });
        to_write.push(WriteItem {
            frame: item.frame,
            slots: vec![item.slot],
        });
    }

    if to_write.is_empty() {
        return BatchPlan {
            immediate,
            to_write,
            active_file: None,
            active_tail: None,
        };
    }

    let active_file = inner.active_file.take();
    let active_tail = inner
        .segments
        .back()
        .filter(|seg| seg.file_len < target.segment_target_bytes)
        .map(|seg| (seg.path.clone(), seg.file_len));
    BatchPlan {
        immediate,
        to_write,
        active_file,
        active_tail,
    }
}

fn execute_coalesced_batch(
    log: &CatchupLog,
    mut batch: Vec<PendingAppend>,
    #[cfg(test)] inject_panic: bool,
) {
    if batch.is_empty() {
        return;
    }
    let mut slot_guard = BatchSlotGuard::new(&batch);

    #[cfg(test)]
    if inject_panic {
        panic!("injected catchup group commit leader panic");
    }

    batch.sort_by_key(|op| (op.frame.first_order, op.seq));
    let max_evictable_order = batch
        .iter()
        .map(|op| op.max_evictable_order)
        .min()
        .unwrap_or(u64::MAX);
    let target = log.append_target(max_evictable_order);
    let BatchPlan {
        immediate,
        to_write,
        active_file,
        active_tail,
    } = prepare_batch_plan(log, target, batch);

    if !to_write.is_empty() {
        let borrowed: Vec<_> = to_write.iter().map(|w| w.frame.as_borrowed()).collect();
        let outcome =
            commit_frames_to_segments(target, &log.inner, active_file, active_tail, &borrowed);

        for (idx, item) in to_write.into_iter().enumerate() {
            if idx < outcome.committed_count {
                for slot in item.slots {
                    slot.set_once(Ok(()));
                }
            } else {
                let err = outcome.error.as_ref().map_or_else(
                    || Error::Io(std::io::Error::other("uncommitted catchup batch failed")),
                    Error::duplicate,
                );
                for slot in item.slots {
                    slot.set_once(Err(err.duplicate()));
                }
            }
        }
    }

    for (slot, res) in immediate {
        slot.set_once(res);
    }
    slot_guard.mark_all_notified();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catchup::{FRAME_HEADER_BYTES, codec::encode_frame_header, retention::MIN_CATCHUP_BYTES},
        test_support::{create_store, dummy_batch, grp_id},
    };
    use bytes::Bytes;
    use contracts::replication::codec::encode_batch;
    use volume::Limits;

    fn owned_frame(order: u64, fill: u8, payload_bytes: usize) -> Result<OwnedEncodedFrame> {
        let batch = dummy_batch(
            grp_id(7),
            1,
            order,
            u64::from(order > 1),
            Bytes::from(vec![fill; payload_bytes]),
        );
        let body = encode_batch(&batch)?;
        let header = encode_frame_header(
            batch.first_order(),
            batch.last_order(),
            batch.entry_term,
            batch.batch_digest(),
            &body,
        )?;
        Ok(OwnedEncodedFrame {
            first_order: batch.first_order(),
            last_order: batch.last_order(),
            entry_term: batch.entry_term,
            digest: batch.batch_digest(),
            header,
            body,
        })
    }

    #[test]
    fn coalesced_batch_sorts_dedups_and_isolates_per_op_results() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-coalesce-mixed");
        let log = CatchupLog::open(clog_dir.clone(), store.clone(), MIN_CATCHUP_BYTES)?;

        let f1 = owned_frame(1, 1, 20 * 1024)?;
        let s1 = Arc::new(OpSlot::new());
        // Submitted out of order (3 before 2), plus duplicate of 2, conflict on 2, and gap 5.
        let f3 = owned_frame(3, 3, 20 * 1024)?;
        let s3 = Arc::new(OpSlot::new());
        let f2 = owned_frame(2, 2, 20 * 1024)?;
        let s2 = Arc::new(OpSlot::new());
        let f2_dup = owned_frame(2, 2, 20 * 1024)?;
        let s2_dup = Arc::new(OpSlot::new());
        let f2_conflict = owned_frame(2, 99, 20 * 1024)?;
        let s2_conflict = Arc::new(OpSlot::new());
        let f5_gap = owned_frame(5, 5, 1024)?;
        let s5_gap = Arc::new(OpSlot::new());

        let batch = vec![
            PendingAppend {
                seq: 0,
                frame: f1,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s1),
            },
            PendingAppend {
                seq: 1,
                frame: f3,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s3),
            },
            PendingAppend {
                seq: 2,
                frame: f2,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s2),
            },
            PendingAppend {
                seq: 3,
                frame: f2_dup,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s2_dup),
            },
            PendingAppend {
                seq: 4,
                frame: f2_conflict,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s2_conflict),
            },
            PendingAppend {
                seq: 5,
                frame: f5_gap,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s5_gap),
            },
        ];

        execute_coalesced_batch(&log, batch, false);

        assert!(s1.try_take().unwrap().is_ok());
        assert!(s2.try_take().unwrap().is_ok());
        assert!(s2_dup.try_take().unwrap().is_ok());
        assert!(matches!(
            s2_conflict.try_take().unwrap(),
            Err(Error::Corruption(_))
        ));
        assert!(s3.try_take().unwrap().is_ok());
        assert!(matches!(
            s5_gap.try_take().unwrap(),
            Err(Error::Conflict(_))
        ));
        assert_eq!(log.last_order(), 3);
        assert!(log.total_bytes() <= MIN_CATCHUP_BYTES);
        assert_eq!(FRAME_HEADER_BYTES, 100);

        let reopened = CatchupLog::open(clog_dir, store, MIN_CATCHUP_BYTES)?;
        assert_eq!(reopened.last_order(), 3);
        Ok(())
    }

    #[test]
    fn coalesced_batch_io_failure_propagates_to_all_waiters_and_preserves_last_order() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
        let clog_dir = dir.path().join("clog-fail-closed");
        let log = CatchupLog::open(clog_dir.clone(), store, MIN_CATCHUP_BYTES)?;

        // Remove the directory after opening so creating the first segment fails closed!
        std::fs::remove_dir_all(&clog_dir)?;

        let f1 = owned_frame(1, 1, 1024)?;
        let s1 = Arc::new(OpSlot::new());
        let f1_dup = owned_frame(1, 1, 1024)?;
        let s1_dup = Arc::new(OpSlot::new());
        let f2 = owned_frame(2, 2, 1024)?;
        let s2 = Arc::new(OpSlot::new());

        let batch = vec![
            PendingAppend {
                seq: 0,
                frame: f1,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s1),
            },
            PendingAppend {
                seq: 1,
                frame: f1_dup,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s1_dup),
            },
            PendingAppend {
                seq: 2,
                frame: f2,
                max_evictable_order: u64::MAX,
                slot: Arc::clone(&s2),
            },
        ];
        execute_coalesced_batch(&log, batch, false);

        assert!(matches!(s1.try_take().unwrap(), Err(Error::Io(_))));
        assert!(matches!(s1_dup.try_take().unwrap(), Err(Error::Io(_))));
        assert!(matches!(s2.try_take().unwrap(), Err(Error::Io(_))));
        assert_eq!(log.last_order(), 0);
        Ok(())
    }
}
