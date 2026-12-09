//! Timing-wheel event handlers (`CellRefill`, `DelayPromote`, `VisibilityExpire`).

use super::{
    ExpiredDlqCandidate, MsgState, NUM_CELLS, QueueRuntime, enqueue_ready_in_shard,
    wheel::{TimerEntry, TimerKind},
};
use crate::catalog::QueueRecord;
use contracts::sqs::{SqsError, SqsResult};
use std::sync::atomic::Ordering;

impl QueueRuntime {
    pub(crate) fn acquire_write_guard(&self) -> SqsResult<parking_lot::RwLockReadGuard<'_, bool>> {
        let guard = self.write_fence.read();
        if *guard {
            return Err(SqsError::non_existent_queue());
        }
        Ok(guard)
    }

    pub(crate) fn is_fenced(&self) -> bool {
        *self.write_fence.read()
    }

    /// Exclusively fence the runtime against all further durable writes, wait for every
    /// in-flight writer to finish, and purge all in-memory + durable records.
    pub(crate) fn fence_and_purge(&self) -> SqsResult<()> {
        let mut fenced = self.write_fence.write();
        *fenced = true;
        self.waiters.notify_waiters();
        self.purge_inner()
    }

    pub fn handle_timer_event(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        let _write_guard = self.acquire_write_guard()?;
        let cell_idx = (entry.cell as usize) % NUM_CELLS;
        match entry.kind {
            TimerKind::CellRefill => self.handle_cell_refill(queue, cell_idx),
            TimerKind::DelayPromote => self.handle_delay_promote(queue, entry, cell_idx),
            TimerKind::VisibilityExpire => self.handle_visibility_expire(queue, entry, cell_idx),
        }
    }

    fn handle_cell_refill(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        {
            let mut shard = self.cells[cell_idx].lock();
            shard.refill_timer_id = None;
            shard.earliest_spilled_delay_ms = None;
            shard.promote_delayed_retry();
        }
        let loaded_ready = self.refill_cell_from_store(queue, cell_idx)?;
        if loaded_ready > 0 {
            self.waiters.notify_waiters();
        }
        let next_delay = {
            let shard = self.cells[cell_idx].lock();
            if shard.refill_timer_id.is_none() {
                shard.earliest_spilled_delay_ms
            } else {
                None
            }
        };
        if let Some(deadline) = next_delay {
            let tid = self.wheel.lock().schedule(
                deadline,
                self.pk.clone(),
                cell_idx as u16,
                0,
                0,
                TimerKind::CellRefill,
            );
            self.cells[cell_idx].lock().refill_timer_id = Some(tid);
            self.wheel_wake.notify_one();
        }
        Ok(None)
    }

    fn handle_delay_promote(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        let mut shard = self.cells[cell_idx].lock();
        let Some(mut idx) = shard.msgs.get(&entry.seq).cloned() else {
            return Ok(None);
        };
        if idx.state != MsgState::Delayed {
            return Ok(None);
        }
        idx.state = MsgState::Ready;
        idx.visibility_timer_id = None;
        let group_clone = idx.group_id.clone();
        shard.msgs.insert(entry.seq, idx);
        enqueue_ready_in_shard(&mut shard, queue.fifo, entry.seq, group_clone.as_deref());
        self.delayed_count.fetch_sub(1, Ordering::Relaxed);
        self.ready_count.fetch_add(1, Ordering::Relaxed);
        self.waiters.notify_waiters();
        Ok(None)
    }

    fn handle_visibility_expire(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        let stored_opt = self
            .durable
            .get_message(&self.qhash, entry.cell, entry.seq)?;
        if let Some(ref rp) = queue.parsed_redrive_policy()
            && let Some(ref stored) = stored_opt
            && stored.receive_count >= rp.max_receive_count
        {
            {
                let mut shard = self.cells[cell_idx].lock();
                let Some(idx) = shard.msgs.get(&entry.seq) else {
                    return Ok(None);
                };
                if idx.state != MsgState::Inflight || idx.receipt_gen != entry.receipt_gen {
                    return Ok(None);
                }
                let idx = shard
                    .msgs
                    .remove(&entry.seq)
                    .ok_or_else(|| SqsError::internal("missing"))?;
                self.inflight_count.fetch_sub(1, Ordering::Relaxed);
                if queue.fifo
                    && let Some(ref g) = idx.group_id
                    && let Some(lane) = shard.fifo_groups.get_mut(g)
                {
                    lane.inflight_count = lane.inflight_count.saturating_sub(1);
                }
            }
            return Ok(Some(ExpiredDlqCandidate {
                cell: entry.cell,
                seq: entry.seq,
                record: stored.clone(),
            }));
        }

        let mut shard = self.cells[cell_idx].lock();
        let Some(mut idx) = shard.msgs.get(&entry.seq).cloned() else {
            return Ok(None);
        };
        if idx.state != MsgState::Inflight || idx.receipt_gen != entry.receipt_gen {
            return Ok(None);
        }
        idx.state = MsgState::Ready;
        idx.visibility_timer_id = None;
        idx.receipt_gen = idx.receipt_gen.saturating_add(1);
        let group_clone = idx.group_id.clone();
        if queue.fifo
            && let Some(ref g) = group_clone
            && let Some(lane) = shard.fifo_groups.get_mut(g)
        {
            lane.inflight_count = lane.inflight_count.saturating_sub(1);
        }
        shard.msgs.insert(entry.seq, idx);
        enqueue_ready_in_shard(&mut shard, queue.fifo, entry.seq, group_clone.as_deref());
        self.inflight_count.fetch_sub(1, Ordering::Relaxed);
        self.ready_count.fetch_add(1, Ordering::Relaxed);
        self.waiters.notify_waiters();
        Ok(None)
    }
}
