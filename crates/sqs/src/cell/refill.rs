//! Demand-paged bounded refill of SQS cell working sets from durable KV storage.

use super::{
    CellShard, EXPIRED_DELETE_BATCH_SIZE, MsgIndex, MsgState, NUM_CELLS, QueueRuntime,
    codec::PayloadStorage,
    enqueue_ready_in_shard,
    store::{CellDurableStore, msg_key, queue_hash},
    wheel::{TimerKind, TimingWheel},
};
use crate::catalog::QueueRecord;
use contracts::sqs::SqsResult;
use model::time::Clock;
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use tokio::sync::Notify;

impl QueueRuntime {
    /// Streaming bounded-memory cold open: populates at most `max_resident_per_cell` non-inflight
    /// entries per cell shard and records `spill_cursor_seq` for demand-paged refill.
    pub fn open_with_resident_cap(
        queue: &QueueRecord,
        durable: CellDurableStore,
        wheel: Arc<Mutex<TimingWheel>>,
        wheel_wake: Arc<Notify>,
        clock: Arc<dyn Clock>,
        max_resident_per_cell: usize,
    ) -> SqsResult<Self> {
        let cap = max_resident_per_cell.max(1);
        let qhash = queue_hash(&queue.pk);
        let now = clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;

        let cells: Vec<Mutex<CellShard>> = (0..NUM_CELLS)
            .map(|_| Mutex::new(CellShard::default()))
            .collect();
        let mut max_seq = 0u64;
        let mut max_fifo_seq = 0u64;
        let mut expired_keys: Vec<Vec<u8>> = Vec::with_capacity(EXPIRED_DELETE_BATCH_SIZE);
        let mut expired_ptrs: Vec<PayloadStorage> = Vec::with_capacity(EXPIRED_DELETE_BATCH_SIZE);
        let mut ready_cnt = 0usize;
        let mut inflight_cnt = 0usize;
        let mut delayed_cnt = 0usize;

        durable.visit_queue_messages(&qhash, |mut msg| {
            max_seq = max_seq.max(msg.seq);
            if let Some(ref seq_str) = msg.sequence_number
                && let Ok(n) = seq_str.parse::<u64>()
            {
                max_fifo_seq = max_fifo_seq.max(n);
            }
            if msg.sent_ts_ms.saturating_add(retention_ms) <= now {
                expired_keys.push(msg_key(&qhash, msg.cell, msg.seq));
                expired_ptrs.push(msg.payload);
                if expired_keys.len() >= EXPIRED_DELETE_BATCH_SIZE {
                    let _ = durable.delete_keys_batch(&expired_keys);
                    for p in expired_ptrs.drain(..) {
                        durable.release_payload(&p);
                    }
                    expired_keys.clear();
                }
                return Ok(());
            }

            let cell_idx = (msg.cell as usize) % NUM_CELLS;
            let mut shard = cells[cell_idx].lock();
            if msg.visible_at_ms > now && msg.receive_count > 0 {
                let tid = wheel.lock().schedule(
                    msg.visible_at_ms,
                    queue.pk.clone(),
                    msg.cell,
                    msg.seq,
                    1,
                    TimerKind::VisibilityExpire,
                );
                if queue.fifo
                    && let Some(ref g) = msg.group_id
                {
                    shard
                        .fifo_groups
                        .entry(g.clone())
                        .or_default()
                        .inflight_count += 1;
                }
                shard.msgs.insert(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state: MsgState::Inflight,
                        receipt_gen: 1,
                        visibility_timer_id: Some(tid),
                    },
                );
                inflight_cnt += 1;
            } else if shard.spill_cursor_seq.is_none() && shard.non_inflight_count() < cap {
                let (state, vis_timer) = if msg.visible_at_ms <= now {
                    if msg.receive_count > 0 && msg.first_receive_ts_ms.is_some() {
                        msg.visible_at_ms = now;
                    }
                    enqueue_ready_in_shard(
                        &mut shard,
                        queue.fifo,
                        msg.seq,
                        msg.group_id.as_deref(),
                    );
                    ready_cnt += 1;
                    (MsgState::Ready, None)
                } else {
                    let tid = wheel.lock().schedule(
                        msg.visible_at_ms,
                        queue.pk.clone(),
                        msg.cell,
                        msg.seq,
                        1,
                        TimerKind::DelayPromote,
                    );
                    delayed_cnt += 1;
                    (MsgState::Delayed, Some(tid))
                };
                shard.msgs.insert(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state,
                        receipt_gen: 1,
                        visibility_timer_id: vis_timer,
                    },
                );
            } else {
                shard.spill_cursor_seq = Some(
                    shard
                        .spill_cursor_seq
                        .map_or(msg.seq, |cur| cur.min(msg.seq)),
                );
                if msg.visible_at_ms <= now {
                    ready_cnt += 1;
                } else {
                    delayed_cnt += 1;
                    shard.earliest_spilled_delay_ms = Some(
                        shard
                            .earliest_spilled_delay_ms
                            .map_or(msg.visible_at_ms, |cur| cur.min(msg.visible_at_ms)),
                    );
                }
            }
            Ok(())
        })?;

        if !expired_keys.is_empty() {
            let _ = durable.delete_keys_batch(&expired_keys);
            for p in expired_ptrs.drain(..) {
                durable.release_payload(&p);
            }
        }
        let _ = durable.sweep_expired_dedups(&qhash, now);

        for (cell_idx, cell_lock) in cells.iter().enumerate() {
            let delay_deadline = cell_lock.lock().earliest_spilled_delay_ms;
            if let Some(deadline) = delay_deadline {
                let tid = wheel.lock().schedule(
                    deadline,
                    queue.pk.clone(),
                    cell_idx as u16,
                    0,
                    0,
                    TimerKind::CellRefill,
                );
                cell_lock.lock().refill_timer_id = Some(tid);
            }
        }

        Ok(Self {
            pk: queue.pk.clone(),
            qhash,
            durable,
            cells,
            wheel,
            wheel_wake,
            clock,
            waiters: Arc::new(Notify::new()),
            max_resident_per_cell: cap,
            next_seq: AtomicU64::new(max_seq.saturating_add(1)),
            next_fifo_seq: AtomicU64::new(max_fifo_seq.saturating_add(1)),
            rr_cell: AtomicUsize::new(0),
            ready_count: AtomicUsize::new(ready_cnt),
            inflight_count: AtomicUsize::new(inflight_cnt),
            delayed_count: AtomicUsize::new(delayed_cnt),
        })
    }

    /// Demand-page up to the remaining resident budget for `cell_idx` from durable KV storage.
    pub(crate) fn refill_cell_from_store(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
    ) -> SqsResult<usize> {
        let (start_seq, budget) = {
            let mut shard = self.cells[cell_idx].lock();
            let Some(start) = shard.spill_cursor_seq else {
                return Ok(0);
            };
            let budget = self
                .max_resident_per_cell
                .saturating_sub(shard.non_inflight_count());
            if budget == 0 {
                return Ok(0);
            }
            shard.pending_spill_seq = None;
            (start, budget)
        };

        let now = self.clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;
        let (records, has_more) = self.durable.scan_cell_messages_from(
            &self.qhash,
            cell_idx as u16,
            start_seq,
            budget.max(32),
        )?;

        let mut expired_keys = Vec::new();
        let mut expired_ptrs = Vec::new();
        let mut loaded_ready = 0usize;
        let mut loaded_total = 0usize;
        let mut next_cursor: Option<u64> = None;
        let mut delay_timers_to_schedule: Vec<(u64, u64)> = Vec::new();
        let mut earliest_unloaded_delay: Option<u64> = None;
        let last_scanned_seq = records.last().map(|r| r.seq);

        {
            let mut shard = self.cells[cell_idx].lock();
            for msg in records {
                if msg.sent_ts_ms.saturating_add(retention_ms) <= now {
                    expired_keys.push(msg_key(&self.qhash, msg.cell, msg.seq));
                    expired_ptrs.push(msg.payload);
                    if msg.visible_at_ms <= now {
                        self.ready_count.fetch_sub(1, Ordering::Relaxed);
                    } else if msg.receive_count == 0 {
                        self.delayed_count.fetch_sub(1, Ordering::Relaxed);
                    }
                    continue;
                }
                if shard.msgs.contains_key(&msg.seq) {
                    continue;
                }
                if loaded_total >= budget {
                    next_cursor = Some(next_cursor.map_or(msg.seq, |cur| cur.min(msg.seq)));
                    if msg.visible_at_ms > now && msg.receive_count == 0 {
                        earliest_unloaded_delay = Some(
                            earliest_unloaded_delay
                                .map_or(msg.visible_at_ms, |cur| cur.min(msg.visible_at_ms)),
                        );
                    }
                    continue;
                }
                let state = if msg.visible_at_ms <= now {
                    enqueue_ready_in_shard(
                        &mut shard,
                        queue.fifo,
                        msg.seq,
                        msg.group_id.as_deref(),
                    );
                    loaded_ready += 1;
                    MsgState::Ready
                } else {
                    delay_timers_to_schedule.push((msg.seq, msg.visible_at_ms));
                    MsgState::Delayed
                };
                shard.msgs.insert(
                    msg.seq,
                    MsgIndex {
                        group_id: msg.group_id,
                        state,
                        receipt_gen: 1,
                        visibility_timer_id: None,
                    },
                );
                loaded_total += 1;
            }

            if next_cursor.is_none()
                && has_more
                && let Some(last) = last_scanned_seq
            {
                next_cursor = last.checked_add(1);
            }
            shard.spill_cursor_seq = match (next_cursor, shard.pending_spill_seq.take()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if let Some(d) = earliest_unloaded_delay {
                shard.earliest_spilled_delay_ms =
                    Some(shard.earliest_spilled_delay_ms.map_or(d, |cur| cur.min(d)));
            }
        }

        if !delay_timers_to_schedule.is_empty() {
            let mut scheduled = Vec::with_capacity(delay_timers_to_schedule.len());
            {
                let mut w = self.wheel.lock();
                for (seq, deadline) in delay_timers_to_schedule {
                    let tid = w.schedule(
                        deadline,
                        self.pk.clone(),
                        cell_idx as u16,
                        seq,
                        1,
                        TimerKind::DelayPromote,
                    );
                    scheduled.push((seq, tid));
                }
            }
            let mut shard = self.cells[cell_idx].lock();
            for (seq, tid) in scheduled {
                if let Some(idx) = shard.msgs.get_mut(&seq) {
                    idx.visibility_timer_id = Some(tid);
                }
            }
            self.wheel_wake.notify_one();
        }

        if !expired_keys.is_empty() {
            let _ = self.durable.delete_keys_batch(&expired_keys);
            for p in expired_ptrs {
                self.durable.release_payload(&p);
            }
        }

        Ok(loaded_ready)
    }

    pub fn cancel_all_timers(&self) {
        let mut timers = Vec::new();
        for cell_lock in &self.cells {
            let mut shard = cell_lock.lock();
            for idx in shard.msgs.values_mut() {
                if let Some(t) = idx.visibility_timer_id.take() {
                    timers.push(t);
                }
            }
            if let Some(t) = shard.refill_timer_id.take() {
                timers.push(t);
            }
        }
        if !timers.is_empty() {
            let mut w = self.wheel.lock();
            for tid in timers {
                w.cancel(tid);
            }
        }
    }
}
