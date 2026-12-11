//! Late-visibility tolerant cross-pod read cursor with bounded duplicate suppression.
//!
//! Sort keys are stamped by each pod's own clock *before* its asynchronous write
//! commits, so rows can become visible out of sort-key order (concurrent publishes,
//! delayed commits, clock skew). The poller therefore never advances an exclusive
//! high-water cursor; it re-reads a monotonic lookback window `[floor_ms, ∞)` every
//! cycle and suppresses already-delivered rows with a bounded `seen` set.

use std::collections::BTreeSet;

use super::ddb_fanout::{DdbPubSubEvent, fnv1a64, window_floor_sk};

/// Lookback window (ms) re-scanned by every active stripe poller: rows that become
/// visible up to this long after their sort-key timestamp (commit delay + clock skew)
/// are still delivered exactly once.
pub const PUBSUB_LOOKBACK_MS: u64 = 5_000;

/// Maximum distinct row keys remembered per active stripe for duplicate suppression.
/// When exceeded, the floor is raised past the oldest key so memory stays bounded and
/// already-delivered rows can never be re-read (overload degrades to skipping only
/// rows older than the raised floor that are still invisible).
pub const PUBSUB_SEEN_CAP: usize = 4_096;

/// Compact unique identity of one fan-out row: `(ts_ms, seq, fnv64(origin_pod))`.
/// A false duplicate would require two pods to share the same millisecond, sequence
/// number, *and* 64-bit pod fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RowKey {
    ts_ms: u64,
    seq: u32,
    pod_hash: u64,
}

impl RowKey {
    fn of(event: &DdbPubSubEvent) -> Self {
        Self {
            ts_ms: event.ts_ms,
            seq: event.seq,
            pod_hash: fnv1a64(event.origin_pod.as_bytes()),
        }
    }
}

/// Per-stripe lookback cursor: monotonic floor + bounded seen set + pre-subscription priming.
#[derive(Debug)]
pub struct LookbackCursor {
    floor_ms: u64,
    start_ms: u64,
    primed: bool,
    seen: BTreeSet<RowKey>,
}

impl LookbackCursor {
    /// Start a cursor for a stripe that became active at `now_ms`. Rows already visible
    /// during the first cycle with `ts < now_ms` are pre-subscription history and are
    /// marked seen without delivery.
    pub fn new(now_ms: u64) -> Self {
        Self {
            floor_ms: now_ms.saturating_sub(PUBSUB_LOOKBACK_MS),
            start_ms: now_ms,
            primed: false,
            seen: BTreeSet::new(),
        }
    }

    /// Advance the monotonic floor to `now_ms - PUBSUB_LOOKBACK_MS` (never backwards, even
    /// if the local clock regresses) and return the exclusive query cursor for a new cycle.
    pub fn begin_cycle(&mut self, now_ms: u64) -> String {
        self.raise_floor(now_ms.saturating_sub(PUBSUB_LOOKBACK_MS));
        window_floor_sk(self.floor_ms)
    }

    /// Mark the end of one complete scan of the window (all pages read).
    pub fn end_cycle(&mut self) {
        self.primed = true;
    }

    /// Record `event` and return `true` exactly once per row if it must be delivered.
    pub fn admit(&mut self, event: &DdbPubSubEvent) -> bool {
        let key = RowKey::of(event);
        if key.ts_ms < self.floor_ms || !self.seen.insert(key) {
            return false;
        }
        let deliver = self.primed || key.ts_ms >= self.start_ms;
        if self.seen.len() > PUBSUB_SEEN_CAP
            && let Some(oldest) = self.seen.first().copied()
        {
            self.raise_floor(oldest.ts_ms.saturating_add(1));
        }
        deliver
    }

    /// Current inclusive floor timestamp (ms).
    pub const fn floor_ms(&self) -> u64 {
        self.floor_ms
    }

    /// Number of remembered row keys (bounded by [`PUBSUB_SEEN_CAP`]).
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }

    fn raise_floor(&mut self, floor_ms: u64) {
        if floor_ms <= self.floor_ms {
            return;
        }
        self.floor_ms = floor_ms;
        let keep = self.seen.split_off(&RowKey {
            ts_ms: floor_ms,
            seq: 0,
            pod_hash: 0,
        });
        self.seen = keep;
    }
}
