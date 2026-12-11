//! Bounded per-node live trace ring (`model::BoundedRing` SSOT) and `:7000` RPC wire codec.
//!
//! Live CloudEvents are best-effort and never written to controller Raft. Each node maintains a
//! fixed-capacity ring (default `16_384` events) that drops the oldest entry on overflow and
//! increments [`EVENTS_RING_DROPPED_TOTAL_METRIC`].

use super::cloudevent::TraceCloudEvent;
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use model::{BoundedRing, Result, binary::Magic};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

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
    /// Deliver events strictly after this per-node sequence number when `last_event_id` is absent.
    pub after_seq: u64,
    /// Optional CloudEvents `id` from HTTP `Last-Event-ID` for ring resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<String>,
    /// Maximum number of matching events to return (clamped to [`MAX_LIVE_EVENTS_POLL_LIMIT`]).
    pub limit: usize,
    /// When `true`, return no historical events and report `next_seq = latest_seq` to anchor a
    /// new live stream cleanly at the current ring tail.
    #[serde(default)]
    pub tail_only: bool,
}

/// Poll reply from a single agent's live event ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsPollResponse {
    pub events: Vec<SequencedTraceEvent>,
    pub next_seq: u64,
    pub latest_seq: u64,
    pub resumed_from_id: bool,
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
    ring: BoundedRing<SequencedTraceEvent>,
}

/// Non-blocking, drop-oldest, bounded per-node live CloudEvent ring backed by [`BoundedRing`].
pub struct LiveEventRing {
    inner: Mutex<LiveEventRingInner>,
    dropped_total: AtomicU64,
}

impl LiveEventRing {
    /// Create a ring with capacity `capacity.max(1)`.
    pub fn new(capacity: usize) -> Self {
        Self {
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
            .push_back(SequencedTraceEvent { seq, event })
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
                .push_back(SequencedTraceEvent { seq, event })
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
        let guard = self.inner.lock();
        let latest_seq = guard.next_seq.saturating_sub(1);
        let dropped_total = self.dropped_total.load(Ordering::Relaxed);

        if req.tail_only {
            return LiveEventsPollResponse {
                events: Vec::new(),
                next_seq: latest_seq,
                latest_seq,
                resumed_from_id: false,
                dropped_total,
            };
        }

        let (start_after, resumed_from_id) = if let Some(last_id) = req.last_event_id.as_deref() {
            match guard.ring.iter().find(|entry| entry.event.id == last_id) {
                Some(found) => (found.seq, true),
                None => {
                    return LiveEventsPollResponse {
                        events: Vec::new(),
                        next_seq: latest_seq,
                        latest_seq,
                        resumed_from_id: false,
                        dropped_total,
                    };
                }
            }
        } else {
            (req.after_seq, false)
        };

        let mut events = Vec::new();
        let mut truncated = false;
        let mut last_returned_seq = start_after;

        for entry in guard.ring.iter() {
            if entry.seq <= start_after {
                continue;
            }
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
            events.push(entry.clone());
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
            resumed_from_id,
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
            after_seq: 0,
            last_event_id: None,
            limit: 16,
            tail_only: false,
        });
        let ids: Vec<&str> = reply.events.iter().map(|e| e.event.id.as_str()).collect();
        assert_eq!(ids, vec!["ev-4", "ev-5", "ev-6", "ev-7"]);
        assert_eq!(reply.dropped_total, 3);
    }

    #[test]
    fn ring_last_event_id_resume_hit_and_miss() {
        let ring = LiveEventRing::new(3);
        for i in 1..=5 {
            ring.push(sample_event(&format!("ev-{i}"), "acct-a", "ns-a", "fn-a"));
        }
        // Retained: ev-3, ev-4, ev-5. Hit on ev-3 delivers ev-4 and ev-5.
        let hit = ring.poll(&LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: None,
            function_name: None,
            after_seq: 0,
            last_event_id: Some("ev-3".into()),
            limit: 16,
            tail_only: false,
        });
        assert!(hit.resumed_from_id);
        let hit_ids: Vec<&str> = hit.events.iter().map(|e| e.event.id.as_str()).collect();
        assert_eq!(hit_ids, vec!["ev-4", "ev-5"]);

        // Evicted ev-1 reports miss (resumed_from_id=false) and anchors next_seq at latest_seq.
        let miss = ring.poll(&LiveEventsPollRequest {
            account: "acct-a".into(),
            namespace: "ns-a".into(),
            types_glob: None,
            function_name: None,
            after_seq: 0,
            last_event_id: Some("ev-1".into()),
            limit: 16,
            tail_only: false,
        });
        assert!(!miss.resumed_from_id);
        assert!(miss.events.is_empty());
        assert_eq!(miss.next_seq, 5);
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
    fn live_events_rpc_wire_codec_contract() {
        let req = LiveEventsRpcReq::PublishBatch {
            events: vec![sample_event("ev-1", "acct-a", "ns-a", "fn-a")],
        };
        assert_codec_contract(&req, encode_live_events_req, decode_live_events_req);

        let resp = LiveEventsRpcResp::Poll(LiveEventsPollResponse {
            events: vec![SequencedTraceEvent {
                seq: 1,
                event: sample_event("ev-1", "acct-a", "ns-a", "fn-a"),
            }],
            next_seq: 1,
            latest_seq: 1,
            resumed_from_id: true,
            dropped_total: 0,
        });
        assert_codec_contract(&resp, encode_live_events_resp, decode_live_events_resp);
    }
}
