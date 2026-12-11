//! ReceiveMessage, DeleteMessage, and ChangeMessageVisibility operations over sharded queue cells.

mod ack;

use super::{
    CellShard, MsgState, NUM_CELLS, QueueRuntime, TentativePopGuard, enqueue_ready_in_shard,
    peek::{build_system_attributes, filter_requested_attrs, filter_requested_msg_attrs},
    wheel::TimerKind,
};
use crate::catalog::QueueRecord;
use contracts::sqs::{
    MoveMessageByCursorReq, ReceiveMessageReq, ReceiveResponseBudget, SqsError, SqsMessage,
    SqsResult,
};
use std::{collections::HashSet, sync::atomic::Ordering};

#[derive(Clone, Copy)]
enum ReceiveKind<'a> {
    Delivery,
    Move(Option<&'a MoveMessageByCursorReq>),
}

impl QueueRuntime {
    /// Pop up to `max_messages` ready messages immediately across sharded cells.
    pub fn try_receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.receive(queue, req, ReceiveKind::Delivery)
    }

    /// Both redrive APIs use the receive authority, without a live timer during handoff.
    pub(crate) fn receive_for_move(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        exact: Option<&MoveMessageByCursorReq>,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.receive(queue, req, ReceiveKind::Move(exact))
    }

    fn receive(
        &self,
        queue: &QueueRecord,
        req: &ReceiveMessageReq,
        kind: ReceiveKind<'_>,
    ) -> SqsResult<Vec<SqsMessage>> {
        let _write_guard = self.acquire_write_guard()?;
        let moving = matches!(kind, ReceiveKind::Move(_));
        let exact = match kind {
            ReceiveKind::Move(Some(req)) => {
                if queue.fifo {
                    return Err(SqsError::invalid_param(
                        "Cursor moves require a Standard queue",
                    ));
                }
                Some((
                    super::peek::decode_peek_cursor(&req.cursor)?,
                    req.message_id.as_str(),
                ))
            }
            _ => None,
        };
        let max = if exact.is_some() {
            1
        } else {
            req.max_number_of_messages.unwrap_or(1).clamp(1, 10) as usize
        };
        let vis_timeout = req.visibility_timeout.unwrap_or(queue.visibility_timeout);
        if vis_timeout > contracts::sqs::MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_param(
                "VisibilityTimeout must be 0..=43200",
            ));
        }

        let now = self.clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;
        let vis_deadline = now.saturating_add(u64::from(vis_timeout) * 1000);
        let start_cell = exact.map_or_else(
            || self.rr_cell.fetch_add(1, Ordering::Relaxed) % NUM_CELLS,
            |((cell, _), _)| usize::from(cell),
        );
        let mut out = Vec::with_capacity(max);
        let mut budget = ReceiveResponseBudget::default();

        for offset in 0..if exact.is_some() { 1 } else { NUM_CELLS } {
            if out.len() >= max {
                break;
            }
            let cell_idx = (start_cell + offset) % NUM_CELLS;
            // Exact selection can reach spilled records behind unrelated resident entries.
            let exact_gate =
                exact.map(|((cell, seq), _)| self.msg_ops.lock(usize::from(cell), seq));
            let selected = if let Some(((cell, seq), id)) = exact {
                let Some((stored, _)) = self.durable.get_message_raw(&self.qhash, cell, seq)?
                else {
                    return Ok(out);
                };
                if stored.message_id != id || stored.visible_at_ms > now {
                    return Ok(out);
                }
                Some(stored)
            } else {
                None
            };
            let (mut popped, needs_refill) = {
                let mut shard = self.cells[cell_idx].lock();
                let items = if let Some(stored) = selected.as_ref() {
                    ack::pop_exact_standard(&mut shard, stored)
                } else {
                    pop_from_shard(&mut shard, queue.fifo, max - out.len())
                };
                if !items.is_empty() {
                    shard.tentative_pop_count =
                        shard.tentative_pop_count.saturating_add(items.len());
                    self.ready_count.fetch_sub(items.len(), Ordering::Relaxed);
                    self.inflight_count
                        .fetch_add(items.len(), Ordering::Relaxed);
                }
                let can_refill = shard.non_inflight_count() < self.max_resident_per_cell
                    || shard.msgs.values().any(|m| m.state == MsgState::Delayed);
                let need = exact.is_none()
                    && items.len() < (max - out.len())
                    && can_refill
                    && (shard.spill_cursor_seq.is_some() || shard.has_due_delayed_retry(now));
                (items, need)
            };
            drop(exact_gate);
            let mut reservation = TentativePopGuard::new(self, cell_idx, popped.len());
            if needs_refill {
                if let Err(err) = self.refill_cell_from_store(queue, cell_idx) {
                    return self.abort_uncommitted(
                        cell_idx,
                        (queue.fifo, exact.is_some()),
                        &popped,
                        reservation,
                        out,
                        err,
                    );
                }
                let mut shard = self.cells[cell_idx].lock();
                let more = pop_from_shard(&mut shard, queue.fifo, max - out.len() - popped.len());
                if !more.is_empty() {
                    shard.tentative_pop_count =
                        shard.tentative_pop_count.saturating_add(more.len());
                    reservation.add(more.len());
                    self.ready_count.fetch_sub(more.len(), Ordering::Relaxed);
                    self.inflight_count.fetch_add(more.len(), Ordering::Relaxed);
                    popped.extend(more);
                }
            }
            if queue.fifo
                && !popped.is_empty()
                && let Err(err) =
                    self.gate_fifo_predecessors(cell_idx, &mut popped, &mut reservation)
            {
                return self.abort_uncommitted(
                    cell_idx,
                    (queue.fifo, exact.is_some()),
                    &popped,
                    reservation,
                    out,
                    err,
                );
            }
            for (idx_pos, (seq, mut receipt_gen, group_id)) in popped.iter().cloned().enumerate() {
                let op_guard = self.msg_ops.lock(cell_idx, seq);
                // Confirm the popped entry was not deleted before we entered the op gate
                // (possible only for a prior VisibilityTimeout=0 receipt sharing `receipt_gen`).
                {
                    let mut shard = self.cells[cell_idx].lock();
                    let still_ours = shard.msgs.get(&seq).is_some_and(|idx| {
                        idx.state == MsgState::Inflight
                            && idx.receipt_gen == receipt_gen
                            && idx.visibility_timer_id.is_none()
                    });
                    if !still_ours {
                        reservation.release_in_shard(&mut shard, 1);
                        continue;
                    }
                }
                // Pre-commit failures release remaining tentative pops.
                let stored = match self
                    .durable
                    .get_message_raw(&self.qhash, cell_idx as u16, seq)
                {
                    Ok(stored) => stored,
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self.abort_uncommitted(
                            cell_idx,
                            (queue.fifo, exact.is_some()),
                            rest,
                            reservation,
                            out,
                            err,
                        );
                    }
                };
                let Some((mut stored, raw)) = stored else {
                    self.drop_missing_inflight(
                        cell_idx,
                        queue.fifo,
                        seq,
                        group_id.as_deref(),
                        &mut reservation,
                    );
                    continue;
                };
                if exact.is_some_and(|(_, id)| stored.message_id != id)
                    || (moving && stored.visible_at_ms > now)
                {
                    drop(op_guard);
                    self.requeue_uncommitted(
                        cell_idx,
                        (queue.fifo, exact.is_some()),
                        &popped[idx_pos..],
                        &mut reservation,
                    );
                    return Ok(out);
                }
                if stored.sent_ts_ms.saturating_add(retention_ms) <= now {
                    let deleted = match self.durable.delete_message_if_eq(
                        &self.qhash,
                        cell_idx as u16,
                        seq,
                        &raw,
                    ) {
                        Ok(deleted) => deleted,
                        Err(err) => {
                            // Preserve retry state without releasing the slab payload.
                            drop(op_guard);
                            let rest = &popped[idx_pos..];
                            return self.abort_uncommitted(
                                cell_idx,
                                (queue.fifo, exact.is_some()),
                                rest,
                                reservation,
                                out,
                                err,
                            );
                        }
                    };
                    if deleted {
                        self.durable.release_payload(&stored.payload);
                    }
                    self.drop_missing_inflight(
                        cell_idx,
                        queue.fifo,
                        seq,
                        group_id.as_deref(),
                        &mut reservation,
                    );
                    continue;
                }
                let body = match self.durable.load_payload(&stored.payload) {
                    Ok(body) => body,
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self.abort_uncommitted(
                            cell_idx,
                            (queue.fifo, exact.is_some()),
                            rest,
                            reservation,
                            out,
                            err,
                        );
                    }
                };
                if !moving {
                    stored.receive_count = stored.receive_count.saturating_add(1);
                    if stored.first_receive_ts_ms.is_none() {
                        stored.first_receive_ts_ms = Some(now);
                    }
                    stored.last_receive_ts_ms = Some(now);
                }
                stored.visible_at_ms = vis_deadline;

                let mut attrs = build_system_attributes(&stored, queue.fifo);
                filter_requested_attrs(&mut attrs, req);
                let mut msg_attrs = stored.message_attributes.clone();
                filter_requested_msg_attrs(&mut msg_attrs, &req.message_attribute_names);

                let prospective_gen = if moving || vis_timeout == 0 {
                    receipt_gen.saturating_add(1)
                } else {
                    receipt_gen
                };
                let mut candidate = SqsMessage {
                    message_id: stored.message_id.clone(),
                    receipt_handle: encode_receipt_handle(
                        &self.pk,
                        cell_idx as u16,
                        seq,
                        prospective_gen,
                    ),
                    md5_of_body: stored.md5_of_body.clone(),
                    body,
                    attributes: attrs,
                    md5_of_message_attributes: stored.md5_of_attributes.clone(),
                    message_attributes: msg_attrs,
                };

                // Admit the response before advancing the durable receive count.
                let admitted = budget
                    .try_admit(&candidate)
                    .map_err(SqsError::from_model_error);
                let committed = match admitted {
                    Ok(true) => self
                        .durable
                        .update_message_if_eq(&self.qhash, &stored, &raw),
                    Ok(false) => Err(SqsError::over_limit(
                        "SQS message exceeds ReceiveMessage RPC response memory/wire budget",
                    )),
                    Err(err) => Err(err),
                };
                match committed {
                    Ok(true) => {}
                    Ok(false) => {
                        // Record disappeared or changed beneath us (e.g. external writer);
                        // never resurrect a deleted record.
                        match self
                            .durable
                            .get_message_raw(&self.qhash, cell_idx as u16, seq)
                        {
                            Ok(None) => {
                                self.drop_missing_inflight(
                                    cell_idx,
                                    queue.fifo,
                                    seq,
                                    group_id.as_deref(),
                                    &mut reservation,
                                );
                                continue;
                            }
                            Ok(Some(_)) => {
                                drop(op_guard);
                                let rest = &popped[idx_pos..];
                                return self.abort_uncommitted(
                                    cell_idx,
                                    (queue.fifo, exact.is_some()),
                                    rest,
                                    reservation,
                                    out,
                                    SqsError::internal(
                                        "ReceiveMessage lost guarded commit to concurrent record rewrite",
                                    ),
                                );
                            }
                            Err(err) => {
                                drop(op_guard);
                                let rest = &popped[idx_pos..];
                                return self.abort_uncommitted(
                                    cell_idx,
                                    (queue.fifo, exact.is_some()),
                                    rest,
                                    reservation,
                                    out,
                                    err,
                                );
                            }
                        }
                    }
                    Err(err) => {
                        drop(op_guard);
                        let rest = &popped[idx_pos..];
                        return self.abort_uncommitted(
                            cell_idx,
                            (queue.fifo, exact.is_some()),
                            rest,
                            reservation,
                            out,
                            err,
                        );
                    }
                }

                // Durable commit point: publish the receive to the runtime (timer or Ready lane).
                if moving {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.receipt_gen = prospective_gen;
                        idx.visible_at_ms = vis_deadline;
                        // No timer while a source-owned synchronous transfer is active.
                    }
                    reservation.release_in_shard(&mut shard, 1);
                } else if vis_timeout == 0 {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        idx.receipt_gen = idx.receipt_gen.saturating_add(1);
                        receipt_gen = idx.receipt_gen;
                        idx.state = MsgState::Ready;
                        idx.visible_at_ms = vis_deadline;
                        if queue.fifo
                            && let Some(ref g) = group_id
                            && let Some(lane) = shard.fifo_groups.get_mut(g)
                        {
                            lane.inflight_count = lane.inflight_count.saturating_sub(1);
                        }
                        enqueue_ready_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
                    }
                    reservation.release_in_shard(&mut shard, 1);
                    drop(shard);
                    self.inflight_count.fetch_sub(1, Ordering::Relaxed);
                    self.ready_count.fetch_add(1, Ordering::Relaxed);
                    self.waiters.notify_waiters();
                    if receipt_gen != prospective_gen {
                        candidate.receipt_handle =
                            encode_receipt_handle(&self.pk, cell_idx as u16, seq, receipt_gen);
                    }
                } else {
                    let mut shard = self.cells[cell_idx].lock();
                    if let Some(idx) = shard.msgs.get_mut(&seq) {
                        let tid = self.wheel.lock().schedule(
                            vis_deadline,
                            self.pk.clone(),
                            cell_idx as u16,
                            seq,
                            receipt_gen,
                            TimerKind::VisibilityExpire,
                        );
                        idx.visibility_timer_id = Some(tid);
                        idx.visible_at_ms = vis_deadline;
                    }
                    reservation.release_in_shard(&mut shard, 1);
                    drop(shard);
                    self.wheel_wake.notify_one();
                }

                drop(op_guard);
                out.push(candidate);
            }
        }
        Ok(out)
    }

    fn drop_missing_inflight(
        &self,
        cell_idx: usize,
        fifo: bool,
        seq: u64,
        group_id: Option<&str>,
        reservation: &mut TentativePopGuard<'_>,
    ) {
        let mut notify_fifo = false;
        let removed = {
            let mut shard = self.cells[cell_idx].lock();
            let existed = shard.msgs.remove(&seq).is_some();
            if existed
                && fifo
                && let Some(g) = group_id
                && let Some(lane) = shard.fifo_groups.get_mut(g)
            {
                lane.inflight_count = lane.inflight_count.saturating_sub(1);
                if lane.inflight_count == 0
                    && (!lane.ready.is_empty()
                        || shard.spill_cursor_seq.is_some()
                        || shard.delayed_retry_seq.is_some())
                {
                    notify_fifo = true;
                }
            }
            reservation.release_in_shard(&mut shard, 1);
            existed
        };
        if removed {
            self.inflight_count.fetch_sub(1, Ordering::Relaxed);
        }
        if notify_fifo {
            self.waiters.notify_waiters();
        }
    }

    /// Single failure exit of `try_receive`: release every popped-but-uncommitted message back to
    /// Ready exactly as it was, then return the already committed batch (its receive counts are
    /// durable, so its receipts must be delivered) or `err` when nothing was committed.
    fn abort_uncommitted(
        &self,
        cell_idx: usize,
        selection: (bool, bool),
        uncommitted: &[(u64, u64, Option<String>)],
        mut reservation: TentativePopGuard<'_>,
        out: Vec<SqsMessage>,
        err: SqsError,
    ) -> SqsResult<Vec<SqsMessage>> {
        self.requeue_uncommitted(cell_idx, selection, uncommitted, &mut reservation);
        if out.is_empty() { Err(err) } else { Ok(out) }
    }

    fn requeue_uncommitted(
        &self,
        cell_idx: usize,
        (fifo, exact): (bool, bool),
        items: &[(u64, u64, Option<String>)],
        reservation: &mut TentativePopGuard<'_>,
    ) {
        if items.is_empty() {
            return;
        }
        let mut restored = 0usize;
        {
            let mut shard = self.cells[cell_idx].lock();
            reservation.release_all_in_shard(&mut shard);
            for (seq, _, group_id) in items.iter().rev() {
                if exact && ack::spill_failed_exact(&mut shard, *seq, self.max_resident_per_cell) {
                    restored += 1;
                    continue;
                }
                if let Some(idx) = shard.msgs.get_mut(seq)
                    && idx.state == MsgState::Inflight
                {
                    idx.state = MsgState::Ready;
                    if fifo && let Some(g) = group_id {
                        let is_new = !shard.fifo_groups.contains_key(g);
                        let lane = shard.fifo_groups.entry(g.clone()).or_default();
                        lane.inflight_count = lane.inflight_count.saturating_sub(1);
                        lane.ready.push_front(*seq);
                        if is_new {
                            shard.fifo_group_order.push_front(g.clone());
                        }
                    } else {
                        shard.standard_ready.push_front(*seq);
                    }
                    restored += 1;
                }
            }
        }
        if restored > 0 {
            self.inflight_count.fetch_sub(restored, Ordering::Relaxed);
            self.ready_count.fetch_add(restored, Ordering::Relaxed);
            self.waiters.notify_waiters();
        }
    }
}

fn pop_from_shard(
    shard: &mut CellShard,
    fifo: bool,
    max: usize,
) -> Vec<(u64, u64, Option<String>)> {
    let mut out = Vec::with_capacity(max);
    if !fifo {
        while out.len() < max {
            let Some(seq) = shard.standard_ready.pop_front() else {
                break;
            };
            if let Some(idx) = shard.msgs.get_mut(&seq)
                && idx.state == MsgState::Ready
            {
                idx.state = MsgState::Inflight;
                out.push((seq, idx.receipt_gen, idx.group_id.clone()));
            }
        }
        return out;
    }

    // FIFO: round-robin across eligible (non-inflight) MessageGroupIds, allowing multiple messages
    // from an eligible group within the same ReceiveMessage batch while blocking concurrent receivers.
    let mut batch_groups: HashSet<String> = HashSet::new();
    let mut idle_rotations = 0usize;
    while out.len() < max {
        let group_count = shard.fifo_group_order.len();
        if group_count == 0 || idle_rotations >= group_count {
            break;
        }
        let Some(g) = shard.fifo_group_order.pop_front() else {
            break;
        };
        let mut popped_any = false;
        let mut keep_group = true;
        if let Some(lane) = shard.fifo_groups.get_mut(&g) {
            let eligible = lane.inflight_count == 0 || batch_groups.contains(&g);
            if eligible
                && let Some(seq) = lane.ready.pop_front()
                && let Some(idx) = shard.msgs.get_mut(&seq)
                && idx.state == MsgState::Ready
            {
                idx.state = MsgState::Inflight;
                lane.inflight_count += 1;
                batch_groups.insert(g.clone());
                out.push((seq, idx.receipt_gen, Some(g.clone())));
                popped_any = true;
            }
            if lane.ready.is_empty() && lane.inflight_count == 0 {
                keep_group = false;
            }
        } else {
            keep_group = false;
        }
        if keep_group {
            shard.fifo_group_order.push_back(g);
        } else {
            shard.fifo_groups.remove(&g);
        }
        if popped_any {
            idle_rotations = 0;
        } else {
            idle_rotations += 1;
        }
    }
    out
}

fn encode_receipt_handle(pk: &str, cell: u16, seq: u64, receipt_gen: u64) -> String {
    format!(
        "{}:{}:{}:{}",
        model::hex::encode(pk.as_bytes()),
        cell,
        seq,
        receipt_gen
    )
}
