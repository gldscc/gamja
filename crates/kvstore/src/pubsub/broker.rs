//! Bounded local Pub/Sub broker with OOM-proof per-subscriber queues and
//! demand-driven cross-pod `_gamja.kvstore.pubsub` stripe pollers.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use contracts::table::{TableId, TablePort};
use model::jitter::DEFAULT_JITTER_BPS;
use model::pattern::glob_match;
use model::time::Clock;
use tokio::sync::{RwLock, Semaphore, mpsc, watch};

use super::ddb_fanout::{DEFAULT_POLL_INTERVAL, PUBSUB_STRIPES, PubSubRow, channel_stripe};
use super::poller::{StripePollerSpec, spawn_stripe_poller};
use super::state::{BrokerState, PubSubScope, SubscriberHandle, SubscriberSlot};
use crate::resp::RespValue;

/// Default maximum queued messages per subscriber before slow-consumer disconnect.
pub const DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS: usize = 256;

/// Default maximum queued bytes per subscriber (`256 KiB`) before slow-consumer disconnect.
pub const DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES: usize = 256 * 1024;

/// Hard maximum active subscriptions (exact channels + patterns) per connection.
pub const MAX_SUBSCRIPTIONS_PER_CONN: usize = 1_024;

/// Maximum UTF-8 byte length for a Pub/Sub channel or pattern name.
pub const MAX_CHANNEL_BYTES: usize = 512;

/// Default broker-wide cap on outstanding (queued or executing) blocking poll queries.
pub const DEFAULT_MAX_INFLIGHT_POLLS: usize = 16;

/// Configuration for [`PubSubBroker`].
#[derive(Debug, Clone)]
pub struct PubSubConfig {
    /// Unique pod identifier stamped into `_gamja.kvstore.pubsub` sort keys to avoid local echo.
    pub pod_id: String,
    /// Resolved `TableId` of `_gamja.kvstore.pubsub`.
    pub pubsub_table_id: TableId,
    /// Per-subscriber outbound message cap (default `256`).
    pub max_subscriber_queue_msgs: usize,
    /// Per-subscriber outbound byte cap (default `256 KiB`).
    pub max_subscriber_queue_bytes: usize,
    /// Maximum exact + pattern subscriptions per connection (default `1_024`).
    pub max_subscriptions_per_conn: usize,
    /// Base interval for active-stripe DDB polling (jittered via `JitterSchedule`).
    pub poll_interval: Duration,
    /// Jitter amplitude in basis points (`0..=5_000`, default `2_000` = ±20%).
    pub poll_jitter_bps: u16,
    /// Broker-wide cap on outstanding blocking poll queries across all stripe pollers,
    /// including queries of stopped pollers that are still executing.
    pub max_inflight_polls: usize,
}

impl PubSubConfig {
    pub fn new(pod_id: impl Into<String>, pubsub_table_id: TableId) -> Self {
        Self {
            pod_id: pod_id.into(),
            pubsub_table_id,
            max_subscriber_queue_msgs: DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS,
            max_subscriber_queue_bytes: DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES,
            max_subscriptions_per_conn: MAX_SUBSCRIPTIONS_PER_CONN,
            poll_interval: DEFAULT_POLL_INTERVAL,
            poll_jitter_bps: DEFAULT_JITTER_BPS,
            max_inflight_polls: DEFAULT_MAX_INFLIGHT_POLLS,
        }
    }
}

/// Hybrid bounded Pub/Sub broker combining microsecond in-pod delivery with
/// demand-driven cross-pod `_gamja.kvstore.pubsub` fan-out.
pub struct PubSubBroker {
    config: PubSubConfig,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    state: RwLock<BrokerState>,
    next_sub_id: AtomicU64,
    next_seq: AtomicU32,
    ddb_polls: Arc<AtomicU64>,
    query_permits: Arc<Semaphore>,
}

impl PubSubBroker {
    /// Construct a new hybrid broker wrapped in `Arc`.
    pub fn new(
        mut config: PubSubConfig,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        config.pod_id = sanitize_pod_id(&config.pod_id);
        config.max_subscriber_queue_msgs = config.max_subscriber_queue_msgs.max(1);
        config.max_subscriber_queue_bytes = config.max_subscriber_queue_bytes.max(1);
        config.max_subscriptions_per_conn = config
            .max_subscriptions_per_conn
            .clamp(1, MAX_SUBSCRIPTIONS_PER_CONN);
        config.max_inflight_polls = config.max_inflight_polls.max(1);
        let query_permits = Arc::new(Semaphore::new(config.max_inflight_polls));
        Arc::new(Self {
            config,
            table,
            clock,
            state: RwLock::new(BrokerState::default()),
            next_sub_id: AtomicU64::new(1),
            next_seq: AtomicU32::new(1),
            ddb_polls: Arc::new(AtomicU64::new(0)),
            query_permits,
        })
    }

    pub fn pod_id(&self) -> &str {
        &self.config.pod_id
    }

    /// Total number of `_gamja.kvstore.pubsub` poll queries executed by this broker.
    pub fn ddb_poll_count(&self) -> u64 {
        self.ddb_polls.load(Ordering::Relaxed)
    }

    /// Number of blocking poll queries currently queued or executing (bounded by
    /// `max_inflight_polls`, including queries outliving a stopped poller).
    pub fn inflight_poll_queries(&self) -> usize {
        self.config
            .max_inflight_polls
            .saturating_sub(self.query_permits.available_permits())
    }

    /// Number of registered subscriber connections.
    pub async fn subscriber_count(&self) -> usize {
        self.state.read().await.subscribers.len()
    }

    /// Number of currently running active-stripe background pollers (`0` when no subscribers exist).
    pub async fn active_poller_count(&self) -> usize {
        self.state.read().await.active_pollers.len()
    }

    /// Register a new bounded subscriber connection scoped to `(namespace, cluster)`.
    pub async fn register_subscriber(
        &self,
        scope: PubSubScope,
    ) -> Result<SubscriberHandle, RespValue> {
        scope.validate()?;
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.config.max_subscriber_queue_msgs);
        let (disconnect_tx, disconnect_rx) = watch::channel(false);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let slot = SubscriberSlot {
            scope: scope.clone(),
            tx,
            queued_bytes: Arc::clone(&queued_bytes),
            max_bytes: self.config.max_subscriber_queue_bytes,
            disconnect_tx,
            channels: BTreeSet::new(),
            patterns: BTreeSet::new(),
        };
        self.state.write().await.subscribers.insert(id, slot);
        Ok(SubscriberHandle {
            id,
            scope,
            queued_bytes,
            rx,
            disconnect_rx,
        })
    }

    /// Remove a subscriber and cancel any stripe pollers that become idle.
    pub async fn disconnect(&self, sub_id: u64) {
        self.state.write().await.evict_subscriber(sub_id, false);
    }

    /// Return the current total subscription count (channels + patterns) for `sub_id`.
    pub async fn subscription_count(&self, sub_id: u64) -> usize {
        self.state
            .read()
            .await
            .subscribers
            .get(&sub_id)
            .map_or(0, SubscriberSlot::total_subscriptions)
    }

    /// Subscribe `sub_id` to one or more exact channels (`SUBSCRIBE ch...`).
    pub async fn subscribe(
        self: &Arc<Self>,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        if channels.is_empty() {
            return Err(RespValue::error(
                "ERR wrong number of arguments for 'SUBSCRIBE' command",
            ));
        }
        let parsed = parse_names(channels, "channel")?;
        let mut st = self.state.write().await;
        let (scope, existing_total, new_count) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let distinct_new: BTreeSet<&str> = parsed
                .iter()
                .filter(|ch| !slot.channels.contains(*ch))
                .map(String::as_str)
                .collect();
            (
                slot.scope.clone(),
                slot.total_subscriptions(),
                distinct_new.len(),
            )
        };
        if existing_total.saturating_add(new_count) > self.config.max_subscriptions_per_conn {
            return Err(RespValue::error(format!(
                "ERR max subscriptions per connection ({}) exceeded",
                self.config.max_subscriptions_per_conn
            )));
        }

        let mut frames = Vec::with_capacity(parsed.len());
        for ch in parsed {
            let inserted = st
                .subscribers
                .get_mut(&sub_id)
                .map(|slot| slot.channels.insert(ch.clone()))
                .unwrap_or(false);
            if inserted {
                st.exact_index
                    .entry((scope.clone(), ch.clone()))
                    .or_default()
                    .insert(sub_id);
                let stripe = channel_stripe(ch.as_bytes());
                *st.exact_stripe_refs
                    .entry((scope.clone(), stripe))
                    .or_insert(0) += 1;
                self.ensure_stripe_poller(&mut st, &scope, stripe);
            }
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            frames.push(RespValue::Push(vec![
                RespValue::bulk("subscribe"),
                RespValue::bulk(ch),
                RespValue::integer(total as i64),
            ]));
        }
        Ok(frames)
    }

    /// Unsubscribe `sub_id` from specified channels, or all channels if `channels` is empty.
    pub async fn unsubscribe(
        &self,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let mut st = self.state.write().await;
        let (scope, targets) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let targets = if channels.is_empty() {
                slot.channels.iter().cloned().collect::<Vec<_>>()
            } else {
                parse_names(channels, "channel")?
            };
            (slot.scope.clone(), targets)
        };

        if targets.is_empty() {
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            return Ok(vec![RespValue::Push(vec![
                RespValue::bulk("unsubscribe"),
                RespValue::Null,
                RespValue::integer(total as i64),
            ])]);
        }

        let mut frames = Vec::with_capacity(targets.len());
        for ch in targets {
            let removed = st
                .subscribers
                .get_mut(&sub_id)
                .map(|slot| slot.channels.remove(&ch))
                .unwrap_or(false);
            if removed {
                st.remove_channel_membership(sub_id, &scope, &ch);
            }
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            frames.push(RespValue::Push(vec![
                RespValue::bulk("unsubscribe"),
                RespValue::bulk(ch),
                RespValue::integer(total as i64),
            ]));
        }
        Ok(frames)
    }

    /// Subscribe `sub_id` to one or more glob patterns (`PSUBSCRIBE pat...`).
    pub async fn psubscribe(
        self: &Arc<Self>,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        if patterns.is_empty() {
            return Err(RespValue::error(
                "ERR wrong number of arguments for 'PSUBSCRIBE' command",
            ));
        }
        let parsed = parse_names(patterns, "pattern")?;
        let mut st = self.state.write().await;
        let (scope, existing_total, new_count) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let distinct_new: BTreeSet<&str> = parsed
                .iter()
                .filter(|pat| !slot.patterns.contains(*pat))
                .map(String::as_str)
                .collect();
            (
                slot.scope.clone(),
                slot.total_subscriptions(),
                distinct_new.len(),
            )
        };
        if existing_total.saturating_add(new_count) > self.config.max_subscriptions_per_conn {
            return Err(RespValue::error(format!(
                "ERR max subscriptions per connection ({}) exceeded",
                self.config.max_subscriptions_per_conn
            )));
        }

        let mut frames = Vec::with_capacity(parsed.len());
        for pat in parsed {
            let inserted = st
                .subscribers
                .get_mut(&sub_id)
                .map(|slot| slot.patterns.insert(pat.clone()))
                .unwrap_or(false);
            if inserted {
                st.pattern_index
                    .entry((scope.clone(), pat.clone()))
                    .or_default()
                    .insert(sub_id);
                st.scope_patterns
                    .entry(scope.clone())
                    .or_default()
                    .insert(pat.clone());
                *st.pattern_scope_refs.entry(scope.clone()).or_insert(0) += 1;
                for stripe in 0..PUBSUB_STRIPES {
                    self.ensure_stripe_poller(&mut st, &scope, stripe);
                }
            }
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            frames.push(RespValue::Push(vec![
                RespValue::bulk("psubscribe"),
                RespValue::bulk(pat),
                RespValue::integer(total as i64),
            ]));
        }
        Ok(frames)
    }

    /// Unsubscribe `sub_id` from specified glob patterns, or all patterns if `patterns` is empty.
    pub async fn punsubscribe(
        &self,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let mut st = self.state.write().await;
        let (scope, targets) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let targets = if patterns.is_empty() {
                slot.patterns.iter().cloned().collect::<Vec<_>>()
            } else {
                parse_names(patterns, "pattern")?
            };
            (slot.scope.clone(), targets)
        };

        if targets.is_empty() {
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            return Ok(vec![RespValue::Push(vec![
                RespValue::bulk("punsubscribe"),
                RespValue::Null,
                RespValue::integer(total as i64),
            ])]);
        }

        let mut frames = Vec::with_capacity(targets.len());
        for pat in targets {
            let removed = st
                .subscribers
                .get_mut(&sub_id)
                .map(|slot| slot.patterns.remove(&pat))
                .unwrap_or(false);
            if removed {
                st.remove_pattern_membership(sub_id, &scope, &pat);
            }
            let total = st
                .subscribers
                .get(&sub_id)
                .map_or(0, SubscriberSlot::total_subscriptions);
            frames.push(RespValue::Push(vec![
                RespValue::bulk("punsubscribe"),
                RespValue::bulk(pat),
                RespValue::integer(total as i64),
            ]));
        }
        Ok(frames)
    }

    /// Publish a message: validate the complete fan-out row first, then deliver locally
    /// (microsecond fast path) and persist 1 short-TTL row to `_gamja.kvstore.pubsub`
    /// for cross-pod fan-out. A rejected publish never touches subscriber queues.
    pub async fn publish(
        &self,
        scope: &PubSubScope,
        channel: &[u8],
        payload: Bytes,
    ) -> Result<i64, RespValue> {
        scope.validate()?;
        let channel_str = parse_single_name(channel, "channel")?;
        let row = PubSubRow::build(
            scope,
            channel_str,
            &payload,
            self.clock.now_ms(),
            self.allocate_seq(),
            &self.config.pod_id,
        )?;
        let delivered = self.deliver_local(scope, channel_str, payload).await;

        let table = Arc::clone(&self.table);
        let table_id = self.config.pubsub_table_id;
        tokio::task::spawn_blocking(move || row.put(table.as_ref(), table_id))
            .await
            .map_err(|_| RespValue::error("ERR pubsub fanout worker failed"))??;

        Ok(delivered as i64)
    }

    /// Deliver an event received from a remote pod to local subscribers (never writes back to DDB).
    pub(crate) async fn deliver_remote(
        &self,
        scope: &PubSubScope,
        channel: &str,
        payload: Bytes,
    ) -> usize {
        self.deliver_local(scope, channel, payload).await
    }

    /// Stop all active background stripe pollers and disconnect all local subscribers.
    pub async fn shutdown(&self) {
        let mut st = self.state.write().await;
        for (_, handle) in st.active_pollers.drain() {
            handle.stop();
        }
        for (_, slot) in st.subscribers.drain() {
            let _ = slot.disconnect_tx.send(true);
        }
        st.exact_index.clear();
        st.pattern_index.clear();
        st.scope_patterns.clear();
        st.exact_stripe_refs.clear();
        st.pattern_scope_refs.clear();
    }

    async fn deliver_local(&self, scope: &PubSubScope, channel: &str, payload: Bytes) -> usize {
        let mut delivered = 0usize;
        let mut overflowed = Vec::new();
        let ch_bytes = Bytes::copy_from_slice(channel.as_bytes());

        {
            let st = self.state.read().await;
            if let Some(sub_ids) = st.exact_index.get(&(scope.clone(), channel.to_owned())) {
                for &sub_id in sub_ids {
                    if let Some(slot) = st.subscribers.get(&sub_id) {
                        let frame = RespValue::Push(vec![
                            RespValue::bulk("message"),
                            RespValue::BulkString(ch_bytes.clone()),
                            RespValue::BulkString(payload.clone()),
                        ]);
                        if slot.try_enqueue(frame) {
                            delivered += 1;
                        } else {
                            overflowed.push(sub_id);
                        }
                    }
                }
            }
            if let Some(patterns) = st.scope_patterns.get(scope) {
                for pat in patterns {
                    if !glob_match(pat, channel) {
                        continue;
                    }
                    let Some(sub_ids) = st.pattern_index.get(&(scope.clone(), pat.clone())) else {
                        continue;
                    };
                    let pat_bytes = Bytes::copy_from_slice(pat.as_bytes());
                    for &sub_id in sub_ids {
                        if overflowed.contains(&sub_id) {
                            continue;
                        }
                        if let Some(slot) = st.subscribers.get(&sub_id) {
                            let frame = RespValue::Push(vec![
                                RespValue::bulk("pmessage"),
                                RespValue::BulkString(pat_bytes.clone()),
                                RespValue::BulkString(ch_bytes.clone()),
                                RespValue::BulkString(payload.clone()),
                            ]);
                            if slot.try_enqueue(frame) {
                                delivered += 1;
                            } else {
                                overflowed.push(sub_id);
                            }
                        }
                    }
                }
            }
        }

        if !overflowed.is_empty() {
            let mut st = self.state.write().await;
            for sub_id in overflowed {
                st.evict_subscriber(sub_id, true);
            }
        }
        delivered
    }

    fn ensure_stripe_poller(
        self: &Arc<Self>,
        st: &mut BrokerState,
        scope: &PubSubScope,
        stripe: u8,
    ) {
        let key = (scope.clone(), stripe);
        if st.active_pollers.contains_key(&key) {
            return;
        }
        let handle = spawn_stripe_poller(StripePollerSpec {
            broker: Arc::downgrade(self),
            table: Arc::clone(&self.table),
            clock: Arc::clone(&self.clock),
            table_id: self.config.pubsub_table_id,
            scope: scope.clone(),
            stripe,
            pod_id: self.config.pod_id.clone(),
            poll_interval: self.config.poll_interval,
            jitter_bps: self.config.poll_jitter_bps,
            poll_counter: Arc::clone(&self.ddb_polls),
            query_permits: Arc::clone(&self.query_permits),
        });
        st.active_pollers.insert(key, handle);
    }

    fn allocate_seq(&self) -> u32 {
        loop {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            if seq != 0 {
                return seq;
            }
        }
    }
}

fn parse_names(raw: &[Bytes], label: &str) -> Result<Vec<String>, RespValue> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(parse_single_name(item, label)?.to_owned());
    }
    Ok(out)
}

fn parse_single_name<'a>(raw: &'a [u8], label: &str) -> Result<&'a str, RespValue> {
    if raw.is_empty() || raw.len() > MAX_CHANNEL_BYTES {
        return Err(RespValue::error(format!(
            "ERR invalid {label} length (must be 1..={MAX_CHANNEL_BYTES} bytes)"
        )));
    }
    std::str::from_utf8(raw)
        .map_err(|_| RespValue::error(format!("ERR {label} must be valid UTF-8")))
}

fn sanitize_pod_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "pod-default".to_owned()
    } else {
        cleaned
    }
}
