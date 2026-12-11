//! DeleteMessage and ChangeMessageVisibility: validate the receipt against the runtime index,
//! commit the guarded durable write, and only then publish the transition to the runtime.
//! A failed durable write leaves the index, counters and visibility timer exactly as before, so
//! a retry with the same receipt re-attempts the durable operation.

use super::super::{MsgState, NUM_CELLS, QueueRuntime, enqueue_ready_in_shard, wheel::TimerKind};
use crate::catalog::QueueRecord;
use contracts::sqs::{SqsError, SqsErrorCode, SqsResult};
use std::sync::atomic::Ordering;

/// Guarded-commit attempts before a receipt operation gives up under concurrent record rewrites.
const MAX_GUARDED_ATTEMPTS: usize = 8;

/// Runtime view of the receipt at validation time.
enum ReceiptCheck {
    /// The index matches the receipt generation (and is inflight when required).
    Current,
    /// No resident index: the message was already deleted (or never belonged to this runtime).
    Absent,
}

impl QueueRuntime {
    pub fn delete_message(&self, queue: &QueueRecord, receipt_handle: &str) -> SqsResult<()> {
        let _write_guard = self.acquire_write_guard()?;
        let (cell, seq, receipt_gen) = self.decode_own_receipt(receipt_handle)?;
        let cell_idx = (cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, seq);
        for _ in 0..MAX_GUARDED_ATTEMPTS {
            match self.check_receipt(cell_idx, seq, receipt_gen, false)? {
                ReceiptCheck::Absent => return Ok(()),
                ReceiptCheck::Current => {}
            }
            let Some((stored, raw)) = self.durable.get_message_raw(&self.qhash, cell, seq)? else {
                // Durable record already gone: reconcile the stale index, nothing to release.
                self.forget_deleted(queue, cell_idx, seq, receipt_gen);
                return Ok(());
            };
            if self
                .durable
                .delete_message_if_eq(&self.qhash, cell, seq, &raw)?
            {
                self.forget_deleted(queue, cell_idx, seq, receipt_gen);
                self.durable.release_payload(&stored.payload);
                return Ok(());
            }
        }
        Err(SqsError::internal(
            "DeleteMessage lost every guarded commit to concurrent record rewrites",
        ))
    }

    pub fn change_visibility(
        &self,
        queue: &QueueRecord,
        receipt_handle: &str,
        visibility_timeout: u32,
    ) -> SqsResult<()> {
        let _write_guard = self.acquire_write_guard()?;
        if visibility_timeout > contracts::sqs::MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(
                "VisibilityTimeout must be 0..=43200",
            ));
        }
        let (cell, seq, receipt_gen) = self.decode_own_receipt(receipt_handle)?;
        let cell_idx = (cell as usize) % NUM_CELLS;
        let _op_guard = self.msg_ops.lock(cell_idx, seq);
        let new_deadline = self
            .clock
            .now_ms()
            .saturating_add(u64::from(visibility_timeout) * 1000);
        for _ in 0..MAX_GUARDED_ATTEMPTS {
            if let ReceiptCheck::Absent = self.check_receipt(cell_idx, seq, receipt_gen, true)? {
                return Err(not_inflight());
            }
            let Some((mut stored, raw)) = self.durable.get_message_raw(&self.qhash, cell, seq)?
            else {
                return Err(not_inflight());
            };
            stored.visible_at_ms = new_deadline;
            if self
                .durable
                .update_message_if_eq(&self.qhash, &stored, &raw)?
            {
                let receipt = (cell, seq, receipt_gen);
                return self.publish_visibility(queue, receipt, visibility_timeout, new_deadline);
            }
        }
        Err(SqsError::internal(
            "ChangeMessageVisibility lost every guarded commit to concurrent record rewrites",
        ))
    }

    fn decode_own_receipt(&self, receipt_handle: &str) -> SqsResult<(u16, u64, u64)> {
        let (pk, cell, seq, receipt_gen) = decode_receipt_handle(receipt_handle)?;
        if pk != self.pk {
            return Err(SqsError::receipt_invalid(
                "ReceiptHandle does not belong to this queue",
            ));
        }
        Ok((cell, seq, receipt_gen))
    }

    /// Read-only receipt validation; never mutates the runtime.
    fn check_receipt(
        &self,
        cell_idx: usize,
        seq: u64,
        receipt_gen: u64,
        require_inflight: bool,
    ) -> SqsResult<ReceiptCheck> {
        let shard = self.cells[cell_idx].lock();
        let Some(idx) = shard.msgs.get(&seq) else {
            return Ok(ReceiptCheck::Absent);
        };
        if require_inflight
            && (idx.state != MsgState::Inflight || idx.visibility_timer_id.is_none())
        {
            return Err(not_inflight());
        }
        if idx.receipt_gen != receipt_gen {
            return Err(if require_inflight {
                not_inflight()
            } else {
                SqsError::receipt_invalid("The input receipt handle is invalid.")
            });
        }
        Ok(ReceiptCheck::Current)
    }

    /// Publish a committed durable delete: drop the index and its timer. When the index moved
    /// to a newer receipt generation meanwhile, its owner reconciles on the durable miss.
    pub(in crate::cell) fn forget_deleted(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
        seq: u64,
        receipt_gen: u64,
    ) {
        let mut shard = self.cells[cell_idx].lock();
        if shard
            .msgs
            .get(&seq)
            .is_none_or(|idx| idx.receipt_gen != receipt_gen)
        {
            return;
        }
        let Some(idx) = shard.msgs.remove(&seq) else {
            return;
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
                    if lane.inflight_count == 0
                        && (!lane.ready.is_empty()
                            || shard.spill_cursor_seq.is_some()
                            || shard.delayed_retry_seq.is_some())
                    {
                        self.waiters.notify_waiters();
                    }
                }
            }
            MsgState::Delayed => {
                self.delayed_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        if let Some(tid) = idx.visibility_timer_id {
            self.wheel.lock().cancel(tid);
        }
    }

    /// Publish a committed durable delete performed by cursor (without a receipt generation check).
    /// Also reconciles approximate counters when the deleted message was spilled outside RAM.
    pub(in crate::cell) fn forget_deleted_by_cursor(
        &self,
        queue: &QueueRecord,
        cell_idx: usize,
        seq: u64,
        visible_at_ms: u64,
    ) {
        let mut shard = self.cells[cell_idx].lock();
        if let Some(idx) = shard.msgs.remove(&seq) {
            match idx.state {
                MsgState::Ready => {
                    let _ =
                        self.ready_count
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(1))
                            });
                }
                MsgState::Inflight => {
                    let _ =
                        self.inflight_count
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(1))
                            });
                    if queue.fifo
                        && let Some(ref g) = idx.group_id
                        && let Some(lane) = shard.fifo_groups.get_mut(g)
                    {
                        lane.inflight_count = lane.inflight_count.saturating_sub(1);
                        if lane.inflight_count == 0
                            && (!lane.ready.is_empty()
                                || shard.spill_cursor_seq.is_some()
                                || shard.delayed_retry_seq.is_some())
                        {
                            self.waiters.notify_waiters();
                        }
                    }
                }
                MsgState::Delayed => {
                    let _ =
                        self.delayed_count
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(1))
                            });
                }
            }
            if let Some(tid) = idx.visibility_timer_id {
                self.wheel.lock().cancel(tid);
            }
        } else if visible_at_ms > self.clock.now_ms() {
            let _ = self
                .delayed_count
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
        } else {
            let _ = self
                .ready_count
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
        }
    }

    /// Publish a committed visibility change under the cell lock (canonical cell -> wheel order):
    /// swap the visibility timer, or return the message to Ready for a zero timeout.
    fn publish_visibility(
        &self,
        queue: &QueueRecord,
        (cell, seq, receipt_gen): (u16, u64, u64),
        visibility_timeout: u32,
        new_deadline: u64,
    ) -> SqsResult<()> {
        let mut shard = self.cells[(cell as usize) % NUM_CELLS].lock();
        let Some(idx) = shard.msgs.get_mut(&seq) else {
            return Err(not_inflight());
        };
        if idx.state != MsgState::Inflight
            || idx.receipt_gen != receipt_gen
            || idx.visibility_timer_id.is_none()
        {
            // The prior visibility timeout already expired while the update was committing.
            return Err(not_inflight());
        }
        let old_timer = idx.visibility_timer_id.take();
        idx.visible_at_ms = new_deadline;
        if visibility_timeout > 0 {
            let mut wheel = self.wheel.lock();
            idx.visibility_timer_id = Some(wheel.schedule(
                new_deadline,
                self.pk.clone(),
                cell,
                seq,
                receipt_gen,
                TimerKind::VisibilityExpire,
            ));
            if let Some(tid) = old_timer {
                wheel.cancel(tid);
            }
            drop(wheel);
            self.wheel_wake.notify_one();
            return Ok(());
        }
        idx.state = MsgState::Ready;
        idx.receipt_gen = idx.receipt_gen.saturating_add(1);
        let group_id = idx.group_id.clone();
        if queue.fifo
            && let Some(ref g) = group_id
            && let Some(lane) = shard.fifo_groups.get_mut(g)
        {
            lane.inflight_count = lane.inflight_count.saturating_sub(1);
        }
        enqueue_ready_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
        if let Some(tid) = old_timer {
            self.wheel.lock().cancel(tid);
        }
        drop(shard);
        self.inflight_count.fetch_sub(1, Ordering::Relaxed);
        self.ready_count.fetch_add(1, Ordering::Relaxed);
        self.waiters.notify_waiters();
        Ok(())
    }
}

fn not_inflight() -> SqsError {
    SqsError::new(
        SqsErrorCode::MessageNotInflight,
        "The message referred to is not in flight",
    )
}

fn decode_receipt_handle(handle: &str) -> SqsResult<(String, u16, u64, u64)> {
    let mut parts = handle.split(':');
    let (Some(pk_hex), Some(cell_s), Some(seq_s), Some(gen_s), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SqsError::receipt_invalid(
            "The input receipt handle is invalid.",
        ));
    };
    let pk_bytes = model::hex::decode_vec(pk_hex)
        .map_err(|_| SqsError::receipt_invalid("The input receipt handle is invalid."))?;
    let pk = String::from_utf8(pk_bytes)
        .map_err(|_| SqsError::receipt_invalid("The input receipt handle is invalid."))?;
    let cell = cell_s
        .parse::<u16>()
        .map_err(|_| SqsError::receipt_invalid("The input receipt handle is invalid."))?;
    let seq = seq_s
        .parse::<u64>()
        .map_err(|_| SqsError::receipt_invalid("The input receipt handle is invalid."))?;
    let receipt_gen = gen_s
        .parse::<u64>()
        .map_err(|_| SqsError::receipt_invalid("The input receipt handle is invalid."))?;
    Ok((pk, cell, seq, receipt_gen))
}
