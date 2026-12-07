//! Timing-wheel event handlers (`RetentionExpire`, `DelayPromote`, `VisibilityExpire`).

use super::{
    ExpiredDlqCandidate, MsgState, NUM_CELLS, QueueRuntime, enqueue_ready_in_shard,
    wheel::{TimerEntry, TimerKind},
};
use crate::catalog::QueueRecord;
use contracts::sqs::{SqsError, SqsResult};
use std::sync::atomic::Ordering;

impl QueueRuntime {
    pub fn handle_timer_event(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        let cell_idx = (entry.cell as usize) % NUM_CELLS;
        match entry.kind {
            TimerKind::RetentionExpire => self.handle_retention_expire(queue, entry, cell_idx),
            TimerKind::DelayPromote => self.handle_delay_promote(queue, entry, cell_idx),
            TimerKind::VisibilityExpire => self.handle_visibility_expire(queue, entry, cell_idx),
        }
    }

    fn handle_retention_expire(
        &self,
        queue: &QueueRecord,
        entry: &TimerEntry,
        cell_idx: usize,
    ) -> SqsResult<Option<ExpiredDlqCandidate>> {
        let vis_timer = {
            let mut shard = self.cells[cell_idx].lock();
            let Some(idx) = shard.msgs.remove(&entry.seq) else {
                return Ok(None);
            };
            match idx.state {
                MsgState::Ready => {
                    self.ready_count.fetch_sub(1, Ordering::Relaxed);
                }
                MsgState::Inflight => {
                    self.inflight_count.fetch_sub(1, Ordering::Relaxed);
                    if queue.fifo
                        && let Some(ref g) = idx.group_id
                        && let Some(lane) = shard.fifo_groups.get_mut(g)
                    {
                        lane.inflight_count = lane.inflight_count.saturating_sub(1);
                    }
                }
                MsgState::Delayed => {
                    self.delayed_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
            idx.visibility_timer_id
        };
        if let Some(vt) = vis_timer {
            self.wheel.lock().cancel(vt);
        }
        if let Some(stored) = self
            .durable
            .get_message(&self.qhash, entry.cell, entry.seq)?
        {
            self.durable
                .delete_message(&self.qhash, entry.cell, entry.seq)?;
            self.durable.release_payload(&stored.payload);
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
            let ret_timer = {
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
                idx.retention_timer_id
            };
            if let Some(rt) = ret_timer {
                self.wheel.lock().cancel(rt);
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
