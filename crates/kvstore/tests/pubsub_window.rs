//! Cross-pod delivery-window contract (#699 round 3): history is never delivered, rows
//! within `PUBSUB_MAX_CLOCK_SKEW_MS` are delivered exactly once, rows beyond it are
//! counted and dropped, and window overflow/gaps fail closed (baseline: explicit error;
//! steady state: only that stripe's subscribers are disconnected).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{InMemoryTablePort, MockClock};
use contracts::table::{AttributeValue, TableId};
use kvstore::pubsub::{
    Admission, DdbPubSubEvent, DisconnectReason, LookbackCursor, MAX_POLL_INTERVAL,
    PUBSUB_MAX_CLOCK_SKEW_MS, PUBSUB_MAX_WINDOW_ROWS, PUBSUB_QUERY_LIMIT, PubSubBroker,
    PubSubConfig, PubSubRow, PubSubScope, SubscriberHandle, WindowFault, channel_stripe,
    window_floor_sk,
};
use kvstore::resp::RespValue;
use model::time::Clock;

const TABLE_ID: TableId = TableId(9004);
const T0: u64 = 1_700_000_000_000;
const SKEW: u64 = PUBSUB_MAX_CLOCK_SKEW_MS;

fn scope() -> PubSubScope {
    PubSubScope::new("tenant-a", "default")
}

fn broker(
    pod_id: &str,
    table: &Arc<InMemoryTablePort>,
    clock: &Arc<MockClock>,
) -> Arc<PubSubBroker> {
    let mut cfg = PubSubConfig::new(pod_id, TABLE_ID);
    cfg.poll_interval = Duration::from_millis(10);
    cfg.poll_jitter_bps = 0;
    cfg.max_subscriber_queue_msgs = 2 * PUBSUB_MAX_WINDOW_ROWS;
    cfg.max_subscriber_queue_bytes = 64 << 20;
    PubSubBroker::new(cfg, Arc::clone(table) as _, Arc::clone(clock) as _)
}

/// Write `count` remote rows stamped at `ts_ms` (seq `1..=count`) directly to the table.
fn put_rows(table: &InMemoryTablePort, channel: &str, ts_ms: u64, count: u32, pod: &str) {
    for seq in 1..=count {
        let payload = format!("{pod}-{ts_ms}-{seq}");
        PubSubRow::build(&scope(), channel, payload.as_bytes(), ts_ms, seq, pod)
            .unwrap()
            .put(table, TABLE_ID)
            .unwrap();
    }
}

async fn subscribe(
    broker: &Arc<PubSubBroker>,
    channel: &str,
) -> Result<SubscriberHandle, RespValue> {
    let sub = broker.register_subscriber(scope()).await.unwrap();
    broker
        .subscribe(sub.id(), &[Bytes::copy_from_slice(channel.as_bytes())])
        .await
        .map(|_| sub)
}

async fn wait_until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait until the broker completed at least two more poll queries (one full cycle).
async fn settle(broker: &PubSubBroker) {
    let start = broker.ddb_poll_count();
    wait_until("poll cycle", async || broker.ddb_poll_count() >= start + 2).await;
}

async fn collect(sub: &mut SubscriberHandle, n: usize) -> Vec<Bytes> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let frame = tokio::time::timeout(Duration::from_secs(10), sub.recv())
            .await
            .expect("timed out waiting for delivery")
            .expect("subscriber closed");
        let RespValue::Push(items) = frame else {
            panic!("unexpected frame {frame:?}");
        };
        let Some(RespValue::BulkString(payload)) = items.last() else {
            panic!("unexpected payload {items:?}");
        };
        out.push(payload.clone());
    }
    out
}

async fn assert_quiet(broker: &PubSubBroker, sub: &mut SubscriberHandle) {
    settle(broker).await;
    assert!(sub.try_recv().is_err(), "unexpected delivery");
}

/// Two distinct channels on the same stripe as `base`, and one on a different stripe.
fn stripe_mates(base: &str) -> (String, String) {
    let stripe = channel_stripe(base.as_bytes());
    let same = (0..)
        .map(|i| format!("mate-{i}"))
        .find(|c| channel_stripe(c.as_bytes()) == stripe)
        .unwrap();
    let other = (0..)
        .map(|i| format!("other-{i}"))
        .find(|c| channel_stripe(c.as_bytes()) != stripe)
        .unwrap();
    (same, other)
}

#[tokio::test]
async fn history_visible_at_activation_is_never_delivered() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let writer = broker("pod-a", &table, &clock);
    put_rows(&table, "orders", T0 - 500, 3, "pod-x");
    put_rows(&table, "orders", T0 + 500, 2, "pod-ahead");

    let mut sub = subscribe(&reader, "orders").await.unwrap();
    assert_quiet(&reader, &mut sub).await;

    writer.publish(&scope(), b"orders", b"fresh").await.unwrap();
    assert_eq!(
        collect(&mut sub, 1).await,
        vec![Bytes::from_static(b"fresh")]
    );
    assert_quiet(&reader, &mut sub).await;
    assert_eq!(reader.counters().skew_dropped, 0);
    reader.shutdown().await;
    writer.shutdown().await;
}

#[tokio::test]
async fn clock_behind_row_inside_the_bound_is_delivered_exactly_once() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let mut sub = subscribe(&reader, "orders").await.unwrap();

    // Visible right after the subscribe reply, stamped 1.5 s behind the reader's clock.
    put_rows(&table, "orders", T0 - 1_500, 1, "pod-behind");
    assert_eq!(collect(&mut sub, 1).await.len(), 1);

    // Walk the window past the row in coverage-preserving steps: never re-delivered.
    for _ in 0..4 {
        clock.advance_ms(SKEW / 2);
        settle(&reader).await;
    }
    assert_quiet(&reader, &mut sub).await;
    assert_eq!(reader.counters().skew_dropped, 0);
    assert!(!sub.is_disconnected());
    reader.shutdown().await;
}

#[tokio::test]
async fn row_beyond_the_bound_is_counted_and_never_delivered() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let mut sub = subscribe(&reader, "orders").await.unwrap();

    put_rows(&table, "orders", T0 - 3_000, 1, "pod-late");
    wait_until("skew drop counted", async || {
        reader.counters().skew_dropped == 1
    })
    .await;
    assert_quiet(&reader, &mut sub).await;
    assert_eq!(reader.counters().skew_dropped, 1, "counted exactly once");
    assert!(!sub.is_disconnected());
    reader.shutdown().await;
}

#[tokio::test]
async fn baseline_window_overflow_fails_activation_with_an_explicit_error() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let (_, other) = stripe_mates("orders");
    put_rows(
        &table,
        "orders",
        T0 - 100,
        PUBSUB_MAX_WINDOW_ROWS as u32 + 1,
        "pod-x",
    );

    let sub = reader.register_subscriber(scope()).await.unwrap();
    let err = reader
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("window overflow during subscription activation"),
        "{err:?}"
    );
    assert_eq!(reader.counters().window_overflows, 1);
    assert_eq!(reader.subscription_count(sub.id()).await, Some(0));
    assert_eq!(reader.active_poller_count().await, 0);
    assert!(!sub.is_disconnected(), "the connection itself stays usable");

    // Other stripes activate normally on the same connection.
    reader
        .subscribe(sub.id(), &[Bytes::from(other)])
        .await
        .unwrap();
    assert_eq!(reader.subscription_count(sub.id()).await, Some(1));
    reader.shutdown().await;
}

#[tokio::test]
async fn steady_state_overflow_disconnects_only_that_stripe() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let writer = broker("pod-a", &table, &clock);
    let (mate, other) = stripe_mates("orders");
    let mut hot = subscribe(&reader, "orders").await.unwrap();
    let mut hot_mate = subscribe(&reader, &mate).await.unwrap();
    let mut cold = subscribe(&reader, &other).await.unwrap();

    put_rows(
        &table,
        "orders",
        T0,
        PUBSUB_MAX_WINDOW_ROWS as u32 + 1,
        "pod-x",
    );
    for sub in [&mut hot, &mut hot_mate] {
        tokio::time::timeout(Duration::from_secs(10), sub.wait_disconnected())
            .await
            .expect("stripe subscribers must be disconnected");
        assert_eq!(
            sub.disconnect_reason(),
            Some(DisconnectReason::StripeWindowOverflow)
        );
    }
    assert_eq!(reader.counters().window_overflows, 1);

    // The publisher and the other stripe are unaffected.
    assert!(!cold.is_disconnected());
    writer
        .publish(&scope(), b"orders", b"still-accepted")
        .await
        .unwrap();
    writer
        .publish(&scope(), other.as_bytes(), b"cold-ok")
        .await
        .unwrap();
    assert_eq!(
        collect(&mut cold, 1).await,
        vec![Bytes::from_static(b"cold-ok")]
    );
    assert!(!cold.is_disconnected());
    assert_eq!(reader.subscriber_count().await, 1);
    assert_eq!(
        reader.active_poller_count().await,
        1,
        "hot stripe was reset"
    );
    reader.shutdown().await;
    writer.shutdown().await;
}

#[tokio::test]
async fn same_timestamp_rows_spanning_pages_are_delivered_once_up_to_the_band_edge() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let mut sub = subscribe(&reader, "orders").await.unwrap();

    let rows = 2 * PUBSUB_QUERY_LIMIT as u32 + 7;
    put_rows(&table, "orders", T0, rows, "pod-x");
    let got = collect(&mut sub, rows as usize).await;
    assert_eq!(got.iter().collect::<BTreeSet<_>>().len(), rows as usize);

    // Advance until the rows' millisecond is exactly the observation-band floor (still
    // read and remembered), then one millisecond past it (pruned and no longer queried).
    for _ in 0..4 {
        clock.advance_ms(SKEW / 2);
        settle(&reader).await;
    }
    assert_quiet(&reader, &mut sub).await;
    clock.advance_ms(1);
    assert_quiet(&reader, &mut sub).await;
    assert_eq!(reader.counters().skew_dropped, 0);
    assert!(!sub.is_disconnected());
    reader.shutdown().await;
}

#[tokio::test]
async fn unobserved_window_gap_disconnects_the_stripe() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let mut sub = subscribe(&reader, "orders").await.unwrap();

    clock.advance_ms(2 * SKEW + 1);
    tokio::time::timeout(Duration::from_secs(10), sub.wait_disconnected())
        .await
        .expect("gap must disconnect the stripe");
    assert_eq!(
        sub.disconnect_reason(),
        Some(DisconnectReason::StripeWindowGap)
    );
    assert_eq!(reader.counters().window_gaps, 1);
    assert_eq!(reader.active_poller_count().await, 0);
    reader.shutdown().await;
}

fn event(ts_ms: u64, seq: u32, pod: &str) -> DdbPubSubEvent {
    DdbPubSubEvent {
        sk: String::new(),
        ts_ms,
        seq,
        origin_pod: pod.to_owned(),
        channel: "orders".to_owned(),
        payload: Bytes::new(),
    }
}

#[test]
fn cursor_baseline_suppresses_then_classifies_by_the_window() {
    let mut cursor = LookbackCursor::new();
    assert!(cursor.in_baseline());
    assert_eq!(
        cursor.begin_cycle(T0).unwrap(),
        window_floor_sk(T0 - 2 * SKEW)
    );
    assert_eq!(cursor.admit(&event(T0, 1, "a")), Ok(Admission::Suppress));
    cursor.end_cycle();
    assert!(!cursor.in_baseline());

    cursor.begin_cycle(T0 + 10).unwrap();
    assert_eq!(cursor.admit(&event(T0, 1, "a")), Ok(Admission::Suppress));
    assert_eq!(cursor.admit(&event(T0, 1, "b")), Ok(Admission::Deliver));
    assert_eq!(cursor.admit(&event(T0, 1, "b")), Ok(Admission::Suppress));
    let floor = cursor.floor_ms();
    assert_eq!(cursor.admit(&event(floor, 2, "b")), Ok(Admission::Deliver));
    assert_eq!(
        cursor.admit(&event(floor - 1, 2, "b")),
        Ok(Admission::SkewDropped)
    );
    assert_eq!(
        cursor.admit(&event(floor - 1, 2, "b")),
        Ok(Admission::Suppress),
        "a skew drop is counted once"
    );
    assert_eq!(
        cursor.admit(&event(cursor.observe_floor_ms() - 1, 1, "c")),
        Ok(Admission::Suppress)
    );
}

#[test]
fn cursor_overflow_never_raises_the_floor_to_make_room() {
    let mut cursor = LookbackCursor::new();
    cursor.begin_cycle(T0).unwrap();
    cursor.end_cycle();
    cursor.begin_cycle(T0).unwrap();
    let floor = cursor.floor_ms();
    for seq in 1..=PUBSUB_MAX_WINDOW_ROWS as u32 {
        assert_eq!(cursor.admit(&event(T0, seq, "x")), Ok(Admission::Deliver));
    }
    assert_eq!(cursor.admit(&event(T0, 0, "y")), Err(WindowFault::Overflow));
    assert_eq!(cursor.floor_ms(), floor);
    assert_eq!(cursor.seen_len(), PUBSUB_MAX_WINDOW_ROWS + 1);
}

#[test]
fn cursor_baseline_overflow_is_a_fault_too() {
    let mut cursor = LookbackCursor::new();
    cursor.begin_cycle(T0).unwrap();
    for seq in 0..PUBSUB_MAX_WINDOW_ROWS as u32 {
        assert_eq!(cursor.admit(&event(T0, seq, "x")), Ok(Admission::Suppress));
    }
    assert_eq!(
        cursor.admit(&event(T0, u32::MAX, "x")),
        Err(WindowFault::Overflow)
    );
}

#[test]
fn cursor_detects_gaps_and_keeps_a_monotonic_floor() {
    let mut cursor = LookbackCursor::new();
    cursor.begin_cycle(T0).unwrap();
    cursor.end_cycle();
    let floor = cursor.floor_ms();

    // A local clock regression never moves the floor back.
    cursor.begin_cycle(T0 - 1_000).unwrap();
    assert_eq!(cursor.floor_ms(), floor);
    cursor.end_cycle();

    // Advancing by exactly the skew bound keeps the band contiguous with coverage.
    cursor.begin_cycle(T0 + SKEW).unwrap();
    cursor.end_cycle();
    // An unfinished cycle does not extend coverage.
    cursor.begin_cycle(T0 + 2 * SKEW).unwrap();
    assert_eq!(cursor.begin_cycle(T0 + 2 * SKEW + 1), Err(WindowFault::Gap));

    // Same-millisecond rows at the band edge stay remembered; one ms later they are pruned.
    let mut edge = LookbackCursor::new();
    edge.begin_cycle(T0).unwrap();
    edge.end_cycle();
    edge.begin_cycle(T0).unwrap();
    assert_eq!(edge.admit(&event(T0, 1, "x")), Ok(Admission::Deliver));
    edge.end_cycle();
    edge.begin_cycle(T0 + SKEW).unwrap();
    edge.end_cycle();
    edge.begin_cycle(T0 + 2 * SKEW).unwrap();
    assert_eq!(edge.observe_floor_ms(), T0);
    assert_eq!(edge.admit(&event(T0, 1, "x")), Ok(Admission::Suppress));
    assert_eq!(edge.seen_len(), 1);
    edge.end_cycle();
    edge.begin_cycle(T0 + 2 * SKEW + 1).unwrap();
    assert_eq!(edge.seen_len(), 0);
}

#[tokio::test]
async fn paginated_activation_suppresses_row_becoming_visible_behind_page_boundary() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);

    // Seed enough rows that baseline paginates (Page 1 = 256 rows, Page 2 = 10 rows).
    put_rows(
        &table,
        "orders",
        T0 - 500,
        PUBSUB_QUERY_LIMIT as u32 + 10,
        "pod-x",
    );

    // Right before Page 2 of baseline executes, make a remote row visible with a sort key
    // strictly below Page 1's pagination boundary (out-of-order visibility during baseline).
    let hook_table = Arc::clone(&table);
    table.set_query_observer(Box::new(move |call, _req| {
        if call == 2 {
            put_rows(&hook_table, "orders", T0 - 600, 1, "pod-late");
        }
    }));

    let mut sub = subscribe(&reader, "orders").await.unwrap();
    assert_quiet(&reader, &mut sub).await;
    assert_eq!(reader.counters().skew_dropped, 0);

    // A post-reply publish (even from a clock-behind pod within the bound) is still delivered once.
    put_rows(&table, "orders", T0 - 1_500, 1, "pod-after");
    assert_eq!(
        collect(&mut sub, 1).await,
        vec![Bytes::from(format!("pod-after-{}-1", T0 - 1_500))]
    );
    assert_quiet(&reader, &mut sub).await;
    reader.shutdown().await;
}

#[tokio::test]
async fn paginated_activation_fails_closed_when_behind_boundary_rows_never_stabilize() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker("pod-b", &table, &clock);
    let (_, other) = stripe_mates("orders");

    put_rows(
        &table,
        "orders",
        T0 - 500,
        PUBSUB_QUERY_LIMIT as u32 + 10,
        "pod-x",
    );

    // On every paginated continuation query (sk > :after at T0 - 500), inject another row
    // behind Page 1's boundary so the baseline never converges within MAX_BASELINE_PASSES.
    let hook_table = Arc::clone(&table);
    let page1_boundary_floor = window_floor_sk(T0 - 550);
    let mut seq = 1u32;
    table.set_query_observer(Box::new(move |_call, req| {
        if let Some(AttributeValue::S(after)) = req.key_condition.expr_attr_values.get(":after")
            && after.as_str() > page1_boundary_floor.as_str()
        {
            let payload = format!("late-{seq}");
            PubSubRow::build(
                &scope(),
                "orders",
                payload.as_bytes(),
                T0 - 600,
                seq,
                "pod-y",
            )
            .unwrap()
            .put(hook_table.as_ref(), TABLE_ID)
            .unwrap();
            seq += 1;
        }
    }));

    let sub = reader.register_subscriber(scope()).await.unwrap();
    let err = reader
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("baseline did not stabilize"),
        "{err:?}"
    );
    assert_eq!(reader.subscription_count(sub.id()).await, Some(0));
    assert_eq!(reader.active_poller_count().await, 0);
    assert!(
        !sub.is_disconnected(),
        "connection stays usable after rollback"
    );

    // Other stripes still activate normally on the same connection.
    reader
        .subscribe(sub.id(), &[Bytes::from(other)])
        .await
        .unwrap();
    assert_eq!(reader.subscription_count(sub.id()).await, Some(1));
    reader.shutdown().await;
}

struct TokioClock {
    origin_ms: u64,
    started: tokio::time::Instant,
}

impl Clock for TokioClock {
    fn now_ms(&self) -> u64 {
        self.origin_ms
            .saturating_add(self.started.elapsed().as_millis() as u64)
    }
}

#[tokio::test(start_paused = true)]
async fn max_poll_interval_with_jitter_never_trips_window_gap() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(TokioClock {
        origin_ms: T0,
        started: tokio::time::Instant::now(),
    });

    // Configure an over-limit 5_000 ms interval with max jitter (5_000 bps = ±50%):
    // broker clamps to MAX_POLL_INTERVAL and poller uses deadline-bounded jitter, so
    // steady-state cycles stay well inside PUBSUB_MAX_CLOCK_SKEW_MS.
    let mut cfg = PubSubConfig::new("pod-b", TABLE_ID);
    cfg.poll_interval = Duration::from_millis(5_000);
    cfg.poll_jitter_bps = 5_000;
    let reader = PubSubBroker::new(cfg, Arc::clone(&table) as _, Arc::clone(&clock) as _);

    let polled = Arc::new(tokio::sync::Notify::new());
    let notify = Arc::clone(&polled);
    table.set_query_observer(Box::new(move |_call, _req| {
        notify.notify_one();
    }));

    let mut sub = subscribe(&reader, "orders").await.unwrap();
    // Consume the baseline notification and let the poller arm its first steady-state sleep.
    polled.notified().await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    async fn wait_poll(polled: &tokio::sync::Notify, broker: &PubSubBroker, before: u64) {
        while broker.ddb_poll_count() == before {
            polled.notified().await;
        }
        // Let `spawn_blocking` return and the poller arm its next `sleep(delay)`.
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }
    for _ in 0..8 {
        let before = reader.ddb_poll_count();
        tokio::time::advance(MAX_POLL_INTERVAL).await;
        wait_poll(&polled, &reader, before).await;
    }
    assert_eq!(reader.counters().window_gaps, 0);
    assert!(!sub.is_disconnected());

    // Delivery still succeeds after sustained idle polling at the max boundary.
    let now = clock.now_ms();
    put_rows(&table, "orders", now, 1, "pod-remote");
    let before = reader.ddb_poll_count();
    tokio::time::advance(MAX_POLL_INTERVAL).await;
    wait_poll(&polled, &reader, before).await;
    assert_eq!(
        collect(&mut sub, 1).await,
        vec![Bytes::from(format!("pod-remote-{now}-1"))]
    );
    assert_eq!(reader.counters().window_gaps, 0);
    reader.shutdown().await;
}
