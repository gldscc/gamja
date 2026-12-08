//! Sharded queue cells (`NUM_CELLS = 16`) with Standard & FIFO lanes, 5m SHA-256 dedup,
//! reactive `tokio::sync::Notify` Long Polling, and timing-wheel visibility/delay management.

pub mod codec;
pub mod receive;
pub mod store;
mod timers;
pub mod wheel;

use crate::{
    catalog::QueueRecord,
    md5::{md5_of_attributes, md5_of_body},
};
use codec::{PayloadStorage, StoredDedupRecord, StoredMessageRecord};
use contracts::sqs::{SendMessageReq, SendMessageResp, SqsError, SqsResult};
use model::time::Clock;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use store::{CellDurableStore, dedup_key, msg_key, queue_hash};
use tokio::sync::Notify;
use wheel::{TimerKind, TimingWheel};

pub const NUM_CELLS: usize = 16;
const FIFO_DEDUP_WINDOW_MS: u64 = 300_000;
const MAX_DEDUP_CAS_ATTEMPTS: usize = 16;

#[derive(Clone, Debug)]
pub(crate) struct MsgIndex {
    pub(crate) group_id: Option<String>,
    pub(crate) state: MsgState,
    pub(crate) receipt_gen: u64,
    pub(crate) visibility_timer_id: Option<u64>,
    pub(crate) retention_timer_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MsgState {
    Delayed,
    Ready,
    Inflight,
}

#[derive(Default)]
pub(crate) struct FifoGroupLane {
    pub(crate) ready: VecDeque<u64>,
    pub(crate) inflight_count: usize,
}

#[derive(Default)]
pub(crate) struct CellShard {
    pub(crate) msgs: HashMap<u64, MsgIndex>,
    pub(crate) standard_ready: VecDeque<u64>,
    pub(crate) fifo_groups: HashMap<String, FifoGroupLane>,
    pub(crate) fifo_group_order: VecDeque<String>,
}

/// Sharded in-memory + durable cell runtime for a single SQS queue.
pub struct QueueRuntime {
    pub pk: String,
    pub qhash: [u8; 8],
    pub(crate) durable: CellDurableStore,
    pub(crate) cells: Vec<Mutex<CellShard>>,
    pub(crate) wheel: Arc<Mutex<TimingWheel>>,
    pub(crate) wheel_wake: Arc<Notify>,
    pub(crate) clock: Arc<dyn Clock>,
    pub waiters: Arc<Notify>,
    next_seq: AtomicU64,
    next_fifo_seq: AtomicU64,
    pub(crate) rr_cell: AtomicUsize,
    pub(crate) ready_count: AtomicUsize,
    pub(crate) inflight_count: AtomicUsize,
    pub(crate) delayed_count: AtomicUsize,
}

#[derive(Clone, Debug)]
pub struct ExpiredDlqCandidate {
    pub cell: u16,
    pub seq: u64,
    pub record: StoredMessageRecord,
}

impl QueueRuntime {
    pub fn open(
        queue: &QueueRecord,
        durable: CellDurableStore,
        wheel: Arc<Mutex<TimingWheel>>,
        wheel_wake: Arc<Notify>,
        clock: Arc<dyn Clock>,
    ) -> SqsResult<Self> {
        let qhash = queue_hash(&queue.pk);
        let (msgs, dedups) = durable.scan_queue_records(&qhash)?;
        let now = clock.now_ms();
        let retention_ms = u64::from(queue.message_retention_period) * 1000;

        let cells: Vec<Mutex<CellShard>> = (0..NUM_CELLS)
            .map(|_| Mutex::new(CellShard::default()))
            .collect();
        let mut max_seq = 0u64;
        let mut max_fifo_seq = 0u64;
        let mut expired_keys = Vec::new();
        let mut expired_ptrs = Vec::new();
        let mut ready_cnt = 0usize;
        let mut inflight_cnt = 0usize;
        let mut delayed_cnt = 0usize;

        for (dkey, drec) in dedups {
            if drec.expires_at_ms <= now {
                expired_keys.push(dkey);
            }
        }

        let mut w = wheel.lock();
        for mut msg in msgs {
            max_seq = max_seq.max(msg.seq);
            if let Some(ref seq_str) = msg.sequence_number
                && let Ok(n) = seq_str.parse::<u64>()
            {
                max_fifo_seq = max_fifo_seq.max(n);
            }
            if msg.sent_ts_ms.saturating_add(retention_ms) <= now {
                expired_keys.push(msg_key(&qhash, msg.cell, msg.seq));
                expired_ptrs.push(msg.payload);
                continue;
            }
            let cell_idx = (msg.cell as usize) % NUM_CELLS;
            let mut shard = cells[cell_idx].lock();
            let retention_timer_id = Some(w.schedule(
                msg.sent_ts_ms.saturating_add(retention_ms),
                queue.pk.clone(),
                msg.cell,
                msg.seq,
                1,
                TimerKind::RetentionExpire,
            ));

            let (state, vis_timer) = if msg.visible_at_ms <= now {
                if msg.receive_count > 0 && msg.first_receive_ts_ms.is_some() {
                    msg.visible_at_ms = now;
                }
                enqueue_ready_in_shard(&mut shard, queue.fifo, msg.seq, msg.group_id.as_deref());
                ready_cnt += 1;
                (MsgState::Ready, None)
            } else if msg.receive_count == 0 {
                let tid = w.schedule(
                    msg.visible_at_ms,
                    queue.pk.clone(),
                    msg.cell,
                    msg.seq,
                    1,
                    TimerKind::DelayPromote,
                );
                delayed_cnt += 1;
                (MsgState::Delayed, Some(tid))
            } else {
                let tid = w.schedule(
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
                inflight_cnt += 1;
                (MsgState::Inflight, Some(tid))
            };
            shard.msgs.insert(
                msg.seq,
                MsgIndex {
                    group_id: msg.group_id,
                    state,
                    receipt_gen: 1,
                    visibility_timer_id: vis_timer,
                    retention_timer_id,
                },
            );
        }
        drop(w);

        if !expired_keys.is_empty() {
            let _ = durable.delete_keys_batch(&expired_keys);
            for p in expired_ptrs {
                durable.release_payload(&p);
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
            next_seq: AtomicU64::new(max_seq.saturating_add(1)),
            next_fifo_seq: AtomicU64::new(max_fifo_seq.saturating_add(1)),
            rr_cell: AtomicUsize::new(0),
            ready_count: AtomicUsize::new(ready_cnt),
            inflight_count: AtomicUsize::new(inflight_cnt),
            delayed_count: AtomicUsize::new(delayed_cnt),
        })
    }

    pub fn approximate_counts(&self) -> (usize, usize, usize) {
        (
            self.ready_count.load(Ordering::Relaxed),
            self.inflight_count.load(Ordering::Relaxed),
            self.delayed_count.load(Ordering::Relaxed),
        )
    }

    pub fn send_message(
        &self,
        queue: &QueueRecord,
        req: &SendMessageReq,
    ) -> SqsResult<SendMessageResp> {
        let body_len = req.message_body.len();
        if body_len > queue.max_message_size {
            return Err(SqsError::invalid_param(format!(
                "Message size {body_len} exceeds queue MaximumMessageSize {}",
                queue.max_message_size
            )));
        }

        let delay_secs = req.delay_seconds.unwrap_or(queue.delay_seconds);
        if delay_secs > contracts::sqs::MAX_DELAY_SECS {
            return Err(SqsError::invalid_param("DelaySeconds must be 0..=900"));
        }

        let md5_body = md5_of_body(&req.message_body);
        let md5_attrs = md5_of_attributes(&req.message_attributes);
        let md5_sys = md5_of_attributes(&req.message_system_attributes);

        let (group_id, dedup_info) = if queue.fifo {
            let group = req
                .message_group_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SqsError::missing_param(
                        "The request must contain the parameter MessageGroupId.",
                    )
                })?;
            if delay_secs > 0 && req.delay_seconds.is_some() {
                return Err(SqsError::invalid_param(
                    "Value for parameter DelaySeconds is invalid for FIFO queues",
                ));
            }
            let dedup_id = match req
                .message_deduplication_id
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                Some(d) => d.to_owned(),
                None if queue.content_based_dedup => {
                    let hash = Sha256::digest(req.message_body.as_bytes());
                    model::hex::encode(hash.as_slice())
                }
                None => {
                    return Err(SqsError::invalid_param(
                        "The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId provided explicitly",
                    ));
                }
            };
            let scope_key = if queue.dedup_scope == "messageGroup" {
                group
            } else {
                ""
            };
            let dkey = dedup_key(&self.qhash, scope_key, &dedup_id);
            (Some(group.to_owned()), Some((dedup_id, dkey)))
        } else {
            (req.message_group_id.clone(), None)
        };

        let max_attempts = if dedup_info.is_some() {
            MAX_DEDUP_CAS_ATTEMPTS
        } else {
            1
        };

        for _ in 0..max_attempts {
            let now = self.clock.now_ms();
            let expected_dedup_raw = if let Some((_, ref dkey)) = dedup_info {
                match self.durable.get_dedup_raw(dkey)? {
                    Some((existing, _)) if existing.expires_at_ms > now => {
                        return Ok(send_resp_from_dedup(existing));
                    }
                    Some((_, raw)) => Some(raw),
                    None => None,
                }
            } else {
                None
            };

            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            let cell_idx = match &group_id {
                Some(g) if queue.fifo => {
                    let h = blake3::hash(g.as_bytes());
                    usize::from(h.as_bytes()[0]) % NUM_CELLS
                }
                _ => self.rr_cell.fetch_add(1, Ordering::Relaxed) % NUM_CELLS,
            };
            let cell = cell_idx as u16;
            let sequence_number = if queue.fifo {
                let fseq = self.next_fifo_seq.fetch_add(1, Ordering::Relaxed);
                Some(format!("{fseq:020}"))
            } else {
                None
            };
            let message_id =
                format_message_id(&self.qhash, cell, seq, now, group_id.as_deref(), &md5_body);
            let (payload, slab_guard) = self.durable.store_payload_staged(&req.message_body)?;
            let visible_at_ms = now.saturating_add(u64::from(delay_secs) * 1000);

            let stored = StoredMessageRecord {
                seq,
                cell,
                message_id: message_id.clone(),
                sent_ts_ms: now,
                visible_at_ms,
                receive_count: 0,
                first_receive_ts_ms: None,
                group_id: group_id.clone(),
                dedup_id: dedup_info.as_ref().map(|(id, _)| id.clone()),
                sequence_number: sequence_number.clone(),
                md5_of_body: md5_body.clone(),
                md5_of_attributes: md5_attrs.clone(),
                md5_of_system_attributes: md5_sys.clone(),
                message_attributes: req.message_attributes.clone(),
                message_system_attributes: req.message_system_attributes.clone(),
                payload,
            };

            if let Some((_, ref dkey)) = dedup_info {
                let dedup_rec = StoredDedupRecord {
                    expires_at_ms: now.saturating_add(FIFO_DEDUP_WINDOW_MS),
                    message_id: message_id.clone(),
                    sequence_number: sequence_number.clone(),
                    md5_of_body: md5_body.clone(),
                    md5_of_attributes: md5_attrs.clone(),
                    md5_of_system_attributes: md5_sys.clone(),
                };
                let committed = self.durable.put_message_with_dedup(
                    &self.qhash,
                    &stored,
                    dkey,
                    &dedup_rec,
                    expected_dedup_raw.as_deref(),
                )?;
                if !committed {
                    drop(slab_guard);
                    let recheck_now = self.clock.now_ms();
                    if let Some(winner) = self.durable.get_dedup(dkey)?
                        && winner.expires_at_ms > recheck_now
                    {
                        return Ok(send_resp_from_dedup(winner));
                    }
                    self.resync_sequences_from_store()?;
                    continue;
                }
            } else {
                self.durable.put_message(&self.qhash, &stored)?;
            }

            let _ = slab_guard.disarm_after_kv_commit();

            let retention_ms = u64::from(queue.message_retention_period) * 1000;
            let mut w = self.wheel.lock();
            let retention_timer_id = Some(w.schedule(
                now.saturating_add(retention_ms),
                self.pk.clone(),
                cell,
                seq,
                1,
                TimerKind::RetentionExpire,
            ));
            let (state, vis_timer) = if delay_secs > 0 {
                let tid = w.schedule(
                    visible_at_ms,
                    self.pk.clone(),
                    cell,
                    seq,
                    1,
                    TimerKind::DelayPromote,
                );
                (MsgState::Delayed, Some(tid))
            } else {
                (MsgState::Ready, None)
            };
            drop(w);

            {
                let mut shard = self.cells[cell_idx].lock();
                if state == MsgState::Ready {
                    enqueue_ready_in_shard(&mut shard, queue.fifo, seq, group_id.as_deref());
                    self.ready_count.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.delayed_count.fetch_add(1, Ordering::Relaxed);
                }
                shard.msgs.insert(
                    seq,
                    MsgIndex {
                        group_id,
                        state,
                        receipt_gen: 1,
                        visibility_timer_id: vis_timer,
                        retention_timer_id,
                    },
                );
            }

            if state == MsgState::Ready {
                self.waiters.notify_waiters();
            }
            self.wheel_wake.notify_one();

            return Ok(SendMessageResp {
                message_id,
                md5_of_message_body: md5_body,
                md5_of_message_attributes: md5_attrs,
                md5_of_message_system_attributes: md5_sys,
                sequence_number,
            });
        }

        Err(SqsError::internal(
            "FIFO deduplication retry limit exceeded",
        ))
    }

    fn resync_sequences_from_store(&self) -> SqsResult<()> {
        let (max_seq, max_fifo_seq) = self.durable.max_queue_sequences(&self.qhash)?;
        self.next_seq
            .fetch_max(max_seq.saturating_add(1), Ordering::Relaxed);
        self.next_fifo_seq
            .fetch_max(max_fifo_seq.saturating_add(1), Ordering::Relaxed);
        Ok(())
    }

    pub fn purge(&self) -> SqsResult<()> {
        let mut timers = Vec::new();
        for cell_lock in &self.cells {
            let mut shard = cell_lock.lock();
            for (_, idx) in shard.msgs.drain() {
                if let Some(t) = idx.visibility_timer_id {
                    timers.push(t);
                }
                if let Some(t) = idx.retention_timer_id {
                    timers.push(t);
                }
            }
            shard.standard_ready.clear();
            shard.fifo_groups.clear();
            shard.fifo_group_order.clear();
        }
        {
            let mut w = self.wheel.lock();
            for tid in timers {
                w.cancel(tid);
            }
        }
        self.ready_count.store(0, Ordering::Relaxed);
        self.inflight_count.store(0, Ordering::Relaxed);
        self.delayed_count.store(0, Ordering::Relaxed);

        let (msgs, dedups) = self.durable.scan_queue_records(&self.qhash)?;
        let mut keys = Vec::with_capacity(msgs.len() + dedups.len());
        for m in &msgs {
            keys.push(msg_key(&self.qhash, m.cell, m.seq));
        }
        for (dk, _) in dedups {
            keys.push(dk);
        }
        self.durable.delete_keys_batch(&keys)?;
        for m in msgs {
            self.durable.release_payload(&m.payload);
        }
        Ok(())
    }

    pub fn load_payload(&self, storage: &PayloadStorage) -> SqsResult<String> {
        self.durable.load_payload(storage)
    }

    pub fn remove_after_dlq_move(
        &self,
        cell: u16,
        seq: u64,
        payload: &PayloadStorage,
    ) -> SqsResult<()> {
        self.durable.delete_message(&self.qhash, cell, seq)?;
        self.durable.release_payload(payload);
        Ok(())
    }
}

pub(crate) fn enqueue_ready_in_shard(
    shard: &mut CellShard,
    fifo: bool,
    seq: u64,
    group_id: Option<&str>,
) {
    if fifo && let Some(g) = group_id {
        let is_new = !shard.fifo_groups.contains_key(g);
        shard
            .fifo_groups
            .entry(g.to_owned())
            .or_default()
            .ready
            .push_back(seq);
        if is_new {
            shard.fifo_group_order.push_back(g.to_owned());
        }
    } else {
        shard.standard_ready.push_back(seq);
    }
}

fn send_resp_from_dedup(existing: StoredDedupRecord) -> SendMessageResp {
    SendMessageResp {
        message_id: existing.message_id,
        md5_of_message_body: existing.md5_of_body,
        md5_of_message_attributes: existing.md5_of_attributes,
        md5_of_message_system_attributes: existing.md5_of_system_attributes,
        sequence_number: existing.sequence_number,
    }
}

fn format_message_id(
    qhash: &[u8; 8],
    cell: u16,
    seq: u64,
    ts_ms: u64,
    group_id: Option<&str>,
    md5_body: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(qhash);
    h.update(cell.to_be_bytes());
    h.update(seq.to_be_bytes());
    h.update(ts_ms.to_be_bytes());
    if let Some(g) = group_id {
        h.update(g.as_bytes());
    }
    h.update(md5_body.as_bytes());
    let d = h.finalize();
    format!(
        "{}-{}-{}-{}-{}",
        model::hex::encode(&d[0..4]),
        model::hex::encode(&d[4..6]),
        model::hex::encode(&d[6..8]),
        model::hex::encode(&d[8..10]),
        model::hex::encode(&d[10..16]),
    )
}
