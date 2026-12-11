//! Bounded per-node live trace ring (`model::BoundedRing` SSOT) and `:7000` RPC wire codec.
//!
//! Live CloudEvents are best-effort and never written to controller Raft. Each node maintains a
//! fixed-capacity ring (default `16_384` events) that drops the oldest entry on overflow and
//! increments [`EVENTS_RING_DROPPED_TOTAL_METRIC`].

use super::cloudevent::{TraceCloudEvent, generate_trace_event_id};
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use model::{BoundedRing, Result, binary::Magic};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Default per-node ring capacity (`16_384` CloudEvents).
pub const DEFAULT_LIVE_EVENT_RING_CAPACITY: usize = 16_384;

/// Maximum events returned in a single `:7000` poll response.
pub const MAX_LIVE_EVENTS_POLL_LIMIT: usize = 512;

/// Maximum events accepted in a single `:7000` publish batch.
pub const MAX_LIVE_EVENTS_PUBLISH_BATCH: usize = 256;

/// Canonical Prometheus counter name exported for drop-oldest ring evictions.
pub const EVENTS_RING_DROPPED_TOTAL_METRIC: &str = "events_ring_dropped_total";

/// Ring-sequenced CloudEvent envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedTraceEvent {
    pub seq: u64,
    pub event: TraceCloudEvent,
}

/// Request sent by the user console SSE fan-in to each agent's live event ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsPollRequest {
    pub account: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types_glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    /// Resume after a previously consumed sequence in this ring incarnation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<LiveEventsCursor>,
    /// Maximum number of matching events to return (clamped to [`MAX_LIVE_EVENTS_POLL_LIMIT`]).
    pub limit: usize,
    /// When `true`, return no historical events and report `next_seq = latest_seq` to anchor a
    /// new live stream cleanly at the current ring tail.
    #[serde(default)]
    pub tail_only: bool,
}

/// Consumed sequence position in one incarnation of an agent ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsCursor {
    pub ring_id: String,
    pub seq: u64,
}

/// Poll reply from a single agent's live event ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsPollResponse {
    pub events: Vec<SequencedTraceEvent>,
    pub next_seq: u64,
    pub latest_seq: u64,
    pub ring_id: String,
    /// Position immediately before this batch's scan.
    pub start_after_seq: u64,
    /// A supplied position was invalidated by evictions or a ring restart.
    pub resume_gap: bool,
    pub dropped_total: u64,
}

/// Typed `:7000` extension RPC request for live CloudEvents ring publish/poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LiveEventsRpcReq {
    PublishBatch { events: Vec<TraceCloudEvent> },
    Poll(LiveEventsPollRequest),
}

/// Typed `:7000` extension RPC response for live CloudEvents ring publish/poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LiveEventsRpcResp {
    Published {
        accepted: u32,
        latest_seq: u64,
        dropped_total: u64,
    },
    Poll(LiveEventsPollResponse),
}

/// Encode a [`LiveEventsRpcReq`] into a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn encode_live_events_req(req: &LiveEventsRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::LiveEventsRpcWire, req)
}

/// Decode a [`LiveEventsRpcReq`] from a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn decode_live_events_req(bytes: &[u8]) -> Result<LiveEventsRpcReq> {
    decode_rpc_wire(Magic::LiveEventsRpcWire, bytes)
}

/// Encode a [`LiveEventsRpcResp`] into a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn encode_live_events_resp(resp: &LiveEventsRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::LiveEventsRpcWire, resp)
}

/// Decode a [`LiveEventsRpcResp`] from a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn decode_live_events_resp(bytes: &[u8]) -> Result<LiveEventsRpcResp> {
    decode_rpc_wire(Magic::LiveEventsRpcWire, bytes)
}

struct LiveEventRingInner {
    next_seq: u64,
    ring: BoundedRing<Arc<SequencedTraceEvent>>,
}

/// Non-blocking, drop-oldest, bounded per-node live CloudEvent ring backed by [`BoundedRing`].
pub struct LiveEventRing {
    id: String,
    inner: Mutex<LiveEventRingInner>,
    dropped_total: AtomicU64,
}

impl LiveEventRing {
    /// Create a ring with capacity `capacity.max(1)`.
    pub fn new(capacity: usize) -> Self {
        Self {
            id: generate_trace_event_id(),
            inner: Mutex::new(LiveEventRingInner {
                next_seq: 1,
                ring: BoundedRing::new(capacity),
            }),
            dropped_total: AtomicU64::new(0),
        }
    }

    /// Create a ring with the canonical `16_384`-event capacity.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_LIVE_EVENT_RING_CAPACITY)
    }

    /// Maximum retained event count.
    pub fn capacity(&self) -> usize {
        self.inner.lock().ring.capacity()
    }

    /// Current number of retained events.
    pub fn len(&self) -> usize {
        self.inner.lock().ring.len()
    }

    /// Whether the ring currently contains zero events.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().ring.is_empty()
    }

    /// Total events evicted due to ring capacity overflow (`events_ring_dropped_total`).
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// Latest sequence number assigned by this ring (`0` if never published to).
    pub fn latest_seq(&self) -> u64 {
        self.inner.lock().next_seq.saturating_sub(1)
    }

    /// Push one CloudEvent into the ring, dropping the oldest event if at capacity.
    ///
    /// Never blocks on subscribers or I/O. Returns the monotonically increasing sequence number.
    pub fn push(&self, event: TraceCloudEvent) -> u64 {
        let mut guard = self.inner.lock();
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        if guard
            .ring
            .push_back(Arc::new(SequencedTraceEvent { seq, event }))
            .is_some()
        {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        seq
    }

    /// Push a batch of CloudEvents under a single short lock acquisition.
    pub fn push_batch(&self, events: impl IntoIterator<Item = TraceCloudEvent>) -> (u32, u64) {
        let mut guard = self.inner.lock();
        let mut accepted = 0u32;
        let mut dropped = 0u64;
        for event in events {
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            if guard
                .ring
                .push_back(Arc::new(SequencedTraceEvent { seq, event }))
                .is_some()
            {
                dropped = dropped.saturating_add(1);
            }
            accepted = accepted.saturating_add(1);
        }
        if dropped > 0 {
            self.dropped_total.fetch_add(dropped, Ordering::Relaxed);
        }
        (accepted, guard.next_seq.saturating_sub(1))
    }

    /// Poll matching events for a scoped `(account, namespace)` subscriber.
    pub fn poll(&self, req: &LiveEventsPollRequest) -> LiveEventsPollResponse {
        let limit = req.limit.clamp(1, MAX_LIVE_EVENTS_POLL_LIMIT);
        let (latest_seq, dropped_total, start_after, resume_gap, snapshot) = {
            let guard = self.inner.lock();
            let latest_seq = guard.next_seq.saturating_sub(1);
            let dropped_total = self.dropped_total.load(Ordering::Relaxed);
            if req.tail_only {
                return LiveEventsPollResponse {
                    events: Vec::new(),
                    next_seq: latest_seq,
                    latest_seq,
                    ring_id: self.id.clone(),
                    start_after_seq: latest_seq,
                    resume_gap: false,
                    dropped_total,
                };
            }
            let oldest_after = latest_seq.saturating_sub(guard.ring.len() as u64);
            let valid_cursor = req.after.as_ref().filter(|after| {
                after.ring_id == self.id && (oldest_after..=latest_seq).contains(&after.seq)
            });
            let start_after = valid_cursor.map_or(oldest_after, |after| after.seq);
            let skip = (start_after - oldest_after) as usize;
            // Snapshot shared references only. Matching and cloning payloads never hold the lock.
            let snapshot = guard.ring.iter().skip(skip).cloned().collect::<Vec<_>>();
            let resume_gap = req.after.is_some() && valid_cursor.is_none();
            (latest_seq, dropped_total, start_after, resume_gap, snapshot)
        };
        let mut events = Vec::new();
        let mut truncated = false;
        let mut last_returned_seq = start_after;

        for entry in snapshot {
            if !entry.event.matches_filter(
                &req.account,
                &req.namespace,
                req.types_glob.as_deref(),
                req.function_name.as_deref(),
            ) {
                continue;
            }
            if events.len() >= limit {
                truncated = true;
                break;
            }
            last_returned_seq = entry.seq;
            events.push((*entry).clone());
        }

        let next_seq = if truncated {
            last_returned_seq
        } else {
            latest_seq
        };

        LiveEventsPollResponse {
            events,
            next_seq,
            latest_seq,
            ring_id: self.id.clone(),
            start_after_seq: start_after,
            resume_gap,
            dropped_total,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::cloudevent::{TraceEventData, TraceEventType};
    use model::binary::contract::assert_codec_contract;

    fn sample_event(id: &str, acct: &str, ns: &str, fn_name: &str) -> TraceCloudEvent {
        TraceCloudEvent::new_at(
            id,
            "/gamja/function",
            TraceEventType::FunctionInvocationSucceeded,
            "2026-01-02T03:04:05.000Z",
            format!("{ns}/function/{fn_name}"),
            TraceEventData::for_function(acct, ns, fn_name, "succeeded"),
        )
    }

    #[test]
    fn ring_drops_oldest_at_capacity_and_tracks_counter() {
        let ring = LiveEventRing::new(4);
        for i in 1..=7 {
            ring.push(sample_event(&format!("ev-{i}"), "acct-a", "ns-a", "fn-a"));
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.dropped_total(), 3);
        assert_eq!(ring.latest_seq(), 7);

        let reply = ring.poll(&LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: None,
            function_name: None,
            after: None,
            limit: 16,
            tail_only: false,
        });
        let ids: Vec<&str> = reply.events.iter().map(|e| e.event.id.as_str()).collect();
        assert_eq!(ids, vec!["ev-4", "ev-5", "ev-6", "ev-7"]);
        assert_eq!(reply.dropped_total, 3);
    }

    #[test]
    fn ring_resume_detects_eviction_and_restart() {
        let ring = LiveEventRing::new(3);
        for i in 1..=5 {
            ring.push(sample_event(&format!("ev-{i}"), "acct-a", "ns-a", "fn-a"));
        }
        let mut req = LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: None,
            function_name: None,
            after: Some(LiveEventsCursor {
                ring_id: ring.id.clone(),
                seq: 3,
            }),
            limit: 16,
            tail_only: false,
        };
        let hit = ring.poll(&req);
        assert!(!hit.resume_gap);
        let hit_ids: Vec<&str> = hit.events.iter().map(|e| e.event.id.as_str()).collect();
        assert_eq!(hit_ids, vec!["ev-4", "ev-5"]);

        req.after = Some(LiveEventsCursor {
            ring_id: ring.id.clone(),
            seq: 1,
        });
        let miss = ring.poll(&req);
        assert!(miss.resume_gap);
        assert_eq!(miss.start_after_seq, 2);
        assert_eq!(miss.events.len(), 3);
        assert_eq!(miss.next_seq, 5);

        let replacement = LiveEventRing::new(3);
        replacement.push(sample_event("after-restart", "acct-a", "ns-a", "fn-a"));
        let restarted = replacement.poll(&req);
        assert!(restarted.resume_gap);
        assert_eq!(restarted.events[0].event.id, "after-restart");
    }

    #[test]
    fn ring_overflow_never_blocks_producers_at_default_capacity() {
        let ring = LiveEventRing::with_default_capacity();
        assert_eq!(ring.capacity(), DEFAULT_LIVE_EVENT_RING_CAPACITY);
        let total = DEFAULT_LIVE_EVENT_RING_CAPACITY + 2_048;
        for i in 0..total {
            ring.push(sample_event(&format!("id-{i}"), "acct-a", "ns-a", "fn-a"));
        }
        assert_eq!(ring.len(), DEFAULT_LIVE_EVENT_RING_CAPACITY);
        assert_eq!(ring.dropped_total(), 2_048);
    }

    #[test]
    fn live_ring_publish_contention_at_capacity() {
        use std::{hint::black_box, sync::Barrier, thread, time::Instant};

        const READERS: usize = 2;
        const PUSHES: usize = 2_048;
        let ring = LiveEventRing::with_default_capacity();
        let sample = sample_event("trace", "acct-a", "ns-a", "fn-a");
        for _ in 0..ring.capacity() {
            ring.push(sample.clone());
        }
        let req = LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: Some("gamja.function.invocation.*.no_match".into()),
            function_name: None,
            after: None,
            limit: MAX_LIVE_EVENTS_POLL_LIMIT,
            tail_only: false,
        };
        let measure = || {
            let mut samples = Vec::with_capacity(PUSHES);
            for _ in 0..PUSHES {
                let event = sample.clone();
                let start = Instant::now();
                black_box(ring.push(event));
                samples.push(start.elapsed());
            }
            samples.sort_unstable();
            (
                samples[PUSHES / 2],
                samples[PUSHES * 99 / 100],
                samples[PUSHES - 1],
            )
        };

        let baseline = measure();
        let ready = Barrier::new(READERS + 1);
        let running = std::sync::atomic::AtomicBool::new(true);
        let contended = thread::scope(|scope| {
            for _ in 0..READERS {
                scope.spawn(|| {
                    black_box(ring.poll(&req));
                    ready.wait();
                    while running.load(Ordering::Relaxed) {
                        black_box(ring.poll(&req));
                    }
                });
            }
            ready.wait();
            let result = measure();
            running.store(false, Ordering::Relaxed);
            result
        });
        assert_eq!(ring.len(), DEFAULT_LIVE_EVENT_RING_CAPACITY);
        assert_eq!(ring.dropped_total(), (2 * PUSHES) as u64);
        eprintln!(
            "live ring publish at {DEFAULT_LIVE_EVENT_RING_CAPACITY} entries, p50/p99/max: no readers {baseline:?}, {READERS} polling readers {contended:?}"
        );
    }

    #[test]
    fn live_events_rpc_wire_codec_contract() {
        let req = LiveEventsRpcReq::PublishBatch {
            events: vec![sample_event("ev-1", "acct-a", "ns-a", "fn-a")],
        };
        assert_codec_contract(&req, encode_live_events_req, decode_live_events_req);

        let poll = LiveEventsRpcReq::Poll(LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: None,
            function_name: None,
            after: Some(LiveEventsCursor {
                ring_id: "ring".into(),
                seq: 1,
            }),
            limit: 10,
            tail_only: false,
        });
        assert_codec_contract(&poll, encode_live_events_req, decode_live_events_req);

        let resp = LiveEventsRpcResp::Poll(LiveEventsPollResponse {
            events: vec![SequencedTraceEvent {
                seq: 1,
                event: sample_event("ev-1", "acct-a", "ns-a", "fn-a"),
            }],
            next_seq: 1,
            latest_seq: 1,
            ring_id: "ring".into(),
            start_after_seq: 0,
            resume_gap: false,
            dropped_total: 0,
        });
        assert_codec_contract(&resp, encode_live_events_resp, decode_live_events_resp);
    }
}
