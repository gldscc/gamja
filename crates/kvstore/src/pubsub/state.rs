//! Bounded subscriber registry, queue byte-accounting, and active-stripe state for Pub/Sub.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{mpsc, watch};

use super::ddb_fanout::{PUBSUB_STRIPES, channel_stripe};
use super::poller::StripePollerHandle;
use crate::engine::schema::MAX_TENANT_SEGMENT_BYTES;
use crate::resp::{RespValue, RespVersion, encoded_len};

/// Tenant & cluster isolation scope for Pub/Sub channels and patterns.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PubSubScope {
    pub namespace: String,
    pub cluster: String,
}

impl PubSubScope {
    pub fn new(namespace: impl Into<String>, cluster: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            cluster: cluster.into(),
        }
    }

    pub fn validate(&self) -> Result<(), RespValue> {
        if self.namespace.is_empty()
            || self.namespace.len() > MAX_TENANT_SEGMENT_BYTES
            || self.namespace.contains(':')
        {
            return Err(RespValue::error("ERR invalid namespace"));
        }
        if self.cluster.is_empty()
            || self.cluster.len() > MAX_TENANT_SEGMENT_BYTES
            || self.cluster.contains(':')
        {
            return Err(RespValue::error("ERR invalid cluster"));
        }
        Ok(())
    }
}

/// Exact conservative byte charge for one queued push frame: the larger of its RESP2 and
/// RESP3 wire encodings (the bytes the session materializes when transferring it to the
/// socket, whatever version is negotiated by then) plus the heap the queue entry owns
/// (the entry itself and the frame's element vector). Payload `Bytes` are shared
/// zero-copy across subscribers and are covered by the wire term.
pub fn queued_frame_charge(frame: &RespValue) -> usize {
    let wire = encoded_len(frame, RespVersion::Resp2).max(encoded_len(frame, RespVersion::Resp3));
    let elements = match frame {
        RespValue::Push(items) | RespValue::Array(items) => items.len(),
        _ => 0,
    };
    wire.saturating_add(elements.saturating_mul(std::mem::size_of::<RespValue>()))
        .saturating_add(std::mem::size_of::<QueuedPubSubFrame>())
}

/// RAII-accounted Pub/Sub frame held inside a subscriber's bounded `mpsc` channel.
pub(crate) struct QueuedPubSubFrame {
    frame: Option<RespValue>,
    bytes: usize,
    queued_bytes: Arc<AtomicUsize>,
}

impl QueuedPubSubFrame {
    pub(crate) fn into_frame(mut self) -> RespValue {
        self.frame
            .take()
            .unwrap_or_else(|| RespValue::Push(Vec::new()))
    }
}

impl Drop for QueuedPubSubFrame {
    fn drop(&mut self) {
        self.queued_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Receiver handle owned by one subscribed client connection.
pub struct SubscriberHandle {
    pub(crate) id: u64,
    pub(crate) scope: PubSubScope,
    pub(crate) queued_bytes: Arc<AtomicUsize>,
    pub(crate) rx: mpsc::Receiver<QueuedPubSubFrame>,
    pub(crate) disconnect_rx: watch::Receiver<bool>,
}

impl SubscriberHandle {
    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn scope(&self) -> &PubSubScope {
        &self.scope
    }

    /// Receive the next pushed Pub/Sub frame (`None` if disconnected).
    pub async fn recv(&mut self) -> Option<RespValue> {
        self.rx.recv().await.map(QueuedPubSubFrame::into_frame)
    }

    /// Non-blocking drain for batching already-queued Pub/Sub frames.
    pub fn try_recv(&mut self) -> Result<RespValue, mpsc::error::TryRecvError> {
        self.rx.try_recv().map(QueuedPubSubFrame::into_frame)
    }

    /// Receive the next pushed Pub/Sub frame, or return `None` immediately if evicted or closed.
    pub async fn recv_or_disconnected(&mut self) -> Option<RespValue> {
        if *self.disconnect_rx.borrow() {
            return None;
        }
        tokio::select! {
            biased;
            res = self.disconnect_rx.changed() => {
                if res.is_err() || *self.disconnect_rx.borrow() {
                    None
                } else {
                    self.rx.recv().await.map(QueuedPubSubFrame::into_frame)
                }
            }
            msg = self.rx.recv() => msg.map(QueuedPubSubFrame::into_frame),
        }
    }

    /// Resolves once the broker evicts this slow subscriber for overflowing its queue caps.
    pub async fn wait_disconnected(&mut self) {
        if *self.disconnect_rx.borrow() {
            return;
        }
        while self.disconnect_rx.changed().await.is_ok() {
            if *self.disconnect_rx.borrow() {
                return;
            }
        }
    }

    /// Bytes currently charged against this subscriber's outbound queue cap.
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Returns `true` if this subscriber was disconnected due to queue overflow.
    pub fn is_disconnected(&self) -> bool {
        *self.disconnect_rx.borrow()
    }
}

pub(crate) struct SubscriberSlot {
    pub(crate) scope: PubSubScope,
    pub(crate) tx: mpsc::Sender<QueuedPubSubFrame>,
    pub(crate) queued_bytes: Arc<AtomicUsize>,
    pub(crate) max_bytes: usize,
    pub(crate) disconnect_tx: watch::Sender<bool>,
    pub(crate) channels: BTreeSet<String>,
    pub(crate) patterns: BTreeSet<String>,
}

impl SubscriberSlot {
    pub(crate) fn total_subscriptions(&self) -> usize {
        self.channels.len().saturating_add(self.patterns.len())
    }

    /// Non-blocking bounded enqueue enforcing both message-count and exact byte caps
    /// ([`queued_frame_charge`]). Returns `false` if the subscriber overflowed either cap
    /// or already closed.
    pub(crate) fn try_enqueue(&self, frame: RespValue) -> bool {
        let charge = queued_frame_charge(&frame);
        let reserved = self
            .queued_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(charge)
                    .filter(|&next| next <= self.max_bytes)
            });
        if reserved.is_err() {
            return false;
        }
        let queued = QueuedPubSubFrame {
            frame: Some(frame),
            bytes: charge,
            queued_bytes: Arc::clone(&self.queued_bytes),
        };
        // On Full/Closed, dropping `queued` automatically releases `charge`.
        self.tx.try_send(queued).is_ok()
    }
}

#[derive(Default)]
pub(crate) struct BrokerState {
    pub(crate) subscribers: HashMap<u64, SubscriberSlot>,
    pub(crate) exact_index: HashMap<(PubSubScope, String), BTreeSet<u64>>,
    pub(crate) pattern_index: HashMap<(PubSubScope, String), BTreeSet<u64>>,
    pub(crate) scope_patterns: HashMap<PubSubScope, BTreeSet<String>>,
    pub(crate) exact_stripe_refs: HashMap<(PubSubScope, u8), usize>,
    pub(crate) pattern_scope_refs: HashMap<PubSubScope, usize>,
    pub(crate) active_pollers: HashMap<(PubSubScope, u8), StripePollerHandle>,
}

impl BrokerState {
    pub(crate) fn is_stripe_active(&self, scope: &PubSubScope, stripe: u8) -> bool {
        self.exact_stripe_refs
            .get(&(scope.clone(), stripe))
            .copied()
            .unwrap_or(0)
            > 0
            || self.pattern_scope_refs.get(scope).copied().unwrap_or(0) > 0
    }

    pub(crate) fn stop_idle_stripe(&mut self, scope: &PubSubScope, stripe: u8) {
        if !self.is_stripe_active(scope, stripe)
            && let Some(handle) = self.active_pollers.remove(&(scope.clone(), stripe))
        {
            handle.stop();
        }
    }

    pub(crate) fn remove_channel_membership(
        &mut self,
        sub_id: u64,
        scope: &PubSubScope,
        channel: &str,
    ) {
        let key = (scope.clone(), channel.to_owned());
        if let Some(set) = self.exact_index.get_mut(&key) {
            set.remove(&sub_id);
            if set.is_empty() {
                self.exact_index.remove(&key);
            }
        }
        let stripe = channel_stripe(channel.as_bytes());
        let stripe_key = (scope.clone(), stripe);
        if let Some(count) = self.exact_stripe_refs.get_mut(&stripe_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.exact_stripe_refs.remove(&stripe_key);
            }
        }
        self.stop_idle_stripe(scope, stripe);
    }

    pub(crate) fn remove_pattern_membership(
        &mut self,
        sub_id: u64,
        scope: &PubSubScope,
        pattern: &str,
    ) {
        let key = (scope.clone(), pattern.to_owned());
        if let Some(set) = self.pattern_index.get_mut(&key) {
            set.remove(&sub_id);
            if set.is_empty() {
                self.pattern_index.remove(&key);
                if let Some(pats) = self.scope_patterns.get_mut(scope) {
                    pats.remove(pattern);
                    if pats.is_empty() {
                        self.scope_patterns.remove(scope);
                    }
                }
            }
        }
        if let Some(count) = self.pattern_scope_refs.get_mut(scope) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.pattern_scope_refs.remove(scope);
            }
        }
        for stripe in 0..PUBSUB_STRIPES {
            self.stop_idle_stripe(scope, stripe);
        }
    }

    pub(crate) fn evict_subscriber(&mut self, sub_id: u64, notify_overflow: bool) {
        let Some(slot) = self.subscribers.remove(&sub_id) else {
            return;
        };
        if notify_overflow {
            let _ = slot.disconnect_tx.send(true);
        }
        for ch in &slot.channels {
            self.remove_channel_membership(sub_id, &slot.scope, ch);
        }
        for pat in &slot.patterns {
            self.remove_pattern_membership(sub_id, &slot.scope, pat);
        }
    }
}
