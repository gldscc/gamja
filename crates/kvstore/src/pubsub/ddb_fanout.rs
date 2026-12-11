//! Cross-pod Pub/Sub fan-out over `_gamja.kvstore.pubsub` (`TablePort`) with
//! deterministic 16-way channel striping, 30-second TTL, and `JitterSchedule` polling.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, KeyCondition, PutItemReq, QueryReq, ReturnValues, TableId, TablePort,
    validate_item,
};
use model::jitter::JitterSchedule;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::broker::PubSubBroker;
use super::state::PubSubScope;
use crate::resp::RespValue;

/// Number of partition stripes (`00..=15`) per `(namespace, cluster)` for Pub/Sub fan-out.
pub const PUBSUB_STRIPES: u8 = 16;

/// Short TTL (seconds) for cross-pod Pub/Sub fan-out rows in `_gamja.kvstore.pubsub`.
pub const PUBSUB_TTL_SECS: u64 = 30;

/// Maximum rows returned per cross-pod Pub/Sub `QueryReq` page.
pub const PUBSUB_QUERY_LIMIT: usize = 256;

/// Default base interval for active-stripe DDB polling (jittered via `JitterSchedule`).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Primary key and payload attribute names for `_gamja.kvstore.pubsub`.
pub const ATTR_PK: &str = "pk";
pub const ATTR_SK: &str = "sk";
pub const ATTR_CH: &str = "ch";
pub const ATTR_PAYLOAD: &str = "payload";
pub const ATTR_TTL_SECS: &str = "ttl_secs";

/// Decoded cross-pod Pub/Sub event read from `_gamja.kvstore.pubsub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdbPubSubEvent {
    pub sk: String,
    pub origin_pod: String,
    pub channel: String,
    pub payload: Bytes,
}

/// Deterministic 16-way stripe index (`0..16`) for a Pub/Sub channel name.
pub fn channel_stripe(channel: &[u8]) -> u8 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in channel {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash % u64::from(PUBSUB_STRIPES)) as u8
}

/// Format the `_gamja.kvstore.pubsub` partition key: `P:{ns}:{cluster}:{stripe:02}`.
pub fn pubsub_pk(namespace: &str, cluster: &str, stripe: u8) -> String {
    format!("P:{namespace}:{cluster}:{stripe:02}")
}

/// Format the `_gamja.kvstore.pubsub` sort key: `{ts_ms_hex16}:{seq_hex8}:{pod_id}`.
pub fn pubsub_sk(ts_ms: u64, seq: u32, pod_id: &str) -> String {
    format!("{ts_ms:016x}:{seq:08x}:{pod_id}")
}

/// Format the initial `last_seen_sk` cursor at `ts_ms` so publishes with `seq >= 1`
/// at `>= ts_ms` satisfy `sk > initial_cursor_sk(ts_ms)`.
pub fn initial_cursor_sk(ts_ms: u64) -> String {
    format!("{ts_ms:016x}:00000000:")
}

/// Extract the `origin_pod` segment from a sort key `{ts_ms_hex16}:{seq_hex8}:{pod_id}`.
pub fn parse_origin_pod(sk: &str) -> Option<&str> {
    let mut parts = sk.splitn(3, ':');
    let _ts = parts.next()?;
    let _seq = parts.next()?;
    let pod = parts.next()?;
    (!pod.is_empty()).then_some(pod)
}

/// Parameters for persisting one cross-pod Pub/Sub fan-out row.
pub struct WriteEventArgs<'a> {
    pub table_id: TableId,
    pub scope: &'a PubSubScope,
    pub channel: &'a str,
    pub payload: &'a [u8],
    pub ts_ms: u64,
    pub seq: u32,
    pub pod_id: &'a str,
}

/// Persist one short-TTL (`now_secs + 30`) fan-out row to `_gamja.kvstore.pubsub`.
pub fn write_pubsub_event(
    table: &dyn TablePort,
    args: &WriteEventArgs<'_>,
) -> Result<String, RespValue> {
    let stripe = channel_stripe(args.channel.as_bytes());
    let pk = pubsub_pk(&args.scope.namespace, &args.scope.cluster, stripe);
    let sk = pubsub_sk(args.ts_ms, args.seq, args.pod_id);
    let ttl_secs = (args.ts_ms / 1_000).saturating_add(PUBSUB_TTL_SECS);

    let mut item: Item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk.clone()));
    item.insert(
        ATTR_CH.to_owned(),
        AttributeValue::S(args.channel.to_owned()),
    );
    item.insert(
        ATTR_PAYLOAD.to_owned(),
        AttributeValue::B(args.payload.to_vec()),
    );
    item.insert(
        ATTR_TTL_SECS.to_owned(),
        AttributeValue::N(ttl_secs.to_string()),
    );

    validate_item(&item)
        .map_err(|e| RespValue::error(format!("ERR pubsub payload invalid: {e}")))?;
    let req = PutItemReq {
        table_id: args.table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    };
    table
        .put_item(&req)
        .map_err(|e| RespValue::error(format!("ERR pubsub fanout write failed: {e}")))?;
    Ok(sk)
}

/// Poll up to `limit` (`<= 256`) events strictly newer than `last_seen_sk` for one stripe.
pub fn poll_pubsub_stripe(
    table: &dyn TablePort,
    table_id: TableId,
    pk: &str,
    last_seen_sk: &str,
    limit: usize,
) -> Result<Vec<DdbPubSubEvent>, String> {
    let bounded_limit = limit.clamp(1, PUBSUB_QUERY_LIMIT);
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
    expr_attr_values.insert(
        ":after".to_owned(),
        AttributeValue::S(last_seen_sk.to_owned()),
    );

    let req = QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk AND sk > :after".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: bounded_limit,
        exclusive_start_key: None,
    };
    let resp = table.query(&req).map_err(|e| e.to_string())?;
    let mut events = Vec::with_capacity(resp.items.len());
    for item in resp.items {
        let Some(AttributeValue::S(sk)) = item.get(ATTR_SK) else {
            continue;
        };
        let Some(origin_pod) = parse_origin_pod(sk) else {
            continue;
        };
        let Some(AttributeValue::S(channel)) = item.get(ATTR_CH) else {
            continue;
        };
        let payload = match item.get(ATTR_PAYLOAD) {
            Some(AttributeValue::B(b)) => Bytes::copy_from_slice(b),
            _ => Bytes::new(),
        };
        events.push(DdbPubSubEvent {
            sk: sk.clone(),
            origin_pod: origin_pod.to_owned(),
            channel: channel.clone(),
            payload,
        });
    }
    Ok(events)
}

/// Owned handle to one active-stripe background poller task.
pub(crate) struct StripePollerHandle {
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl StripePollerHandle {
    pub(crate) fn stop(self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

impl Drop for StripePollerHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

pub(crate) struct StripePollerSpec {
    pub broker: Weak<PubSubBroker>,
    pub table: Arc<dyn TablePort>,
    pub table_id: TableId,
    pub scope: PubSubScope,
    pub stripe: u8,
    pub pod_id: String,
    pub initial_sk: String,
    pub poll_interval: Duration,
    pub jitter_bps: u16,
    pub poll_counter: Arc<AtomicU64>,
}

pub(crate) fn spawn_stripe_poller(spec: StripePollerSpec) -> StripePollerHandle {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let pk = pubsub_pk(&spec.scope.namespace, &spec.scope.cluster, spec.stripe);
    let task = tokio::spawn(async move {
        let mut schedule = JitterSchedule::new_random(spec.poll_interval, spec.jitter_bps);
        let mut last_seen_sk = spec.initial_sk;
        let initial_delay = schedule.initial_phase();
        if !initial_delay.is_zero() {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => return,
                _ = tokio::time::sleep(initial_delay) => {}
            }
        }

        loop {
            if *stop_rx.borrow() {
                break;
            }
            let Some(broker) = spec.broker.upgrade() else {
                break;
            };
            let table = Arc::clone(&spec.table);
            let table_id = spec.table_id;
            let pk_clone = pk.clone();
            let cursor = last_seen_sk.clone();
            spec.poll_counter.fetch_add(1, Ordering::Relaxed);

            let poll_res = tokio::task::spawn_blocking(move || {
                poll_pubsub_stripe(
                    table.as_ref(),
                    table_id,
                    &pk_clone,
                    &cursor,
                    PUBSUB_QUERY_LIMIT,
                )
            })
            .await;

            let mut full_page = false;
            if let Ok(Ok(events)) = poll_res {
                full_page = events.len() >= PUBSUB_QUERY_LIMIT;
                for ev in events {
                    if ev.sk > last_seen_sk {
                        last_seen_sk = ev.sk;
                    }
                    if ev.origin_pod == spec.pod_id {
                        continue;
                    }
                    broker
                        .deliver_remote(&spec.scope, &ev.channel, ev.payload)
                        .await;
                }
            }
            drop(broker);

            if full_page {
                tokio::task::yield_now().await;
                continue;
            }
            let delay = schedule.next_interval();
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });

    StripePollerHandle { stop_tx, task }
}
