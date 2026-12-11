//! Deterministic regression tests for Pub/Sub activation back-pressure retries (#1462).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{InMemoryTablePort, MockClock};
use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CommitTransactReq,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp,
};
use kvstore::pubsub::{PubSubBroker, PubSubConfig, PubSubScope};
use kvstore::resp::RespValue;
use model::{Error, Result};

const TABLE_ID: TableId = TableId(9004);
const T0: u64 = 1_700_000_000_000;

const MODE_OK: u8 = 0;
const MODE_RESOURCE_EXHAUSTED_N: u8 = 1;
const MODE_ALWAYS_RESOURCE_EXHAUSTED: u8 = 2;
const MODE_BACKEND_ERROR: u8 = 3;
const MODE_INVALID_ARG: u8 = 4;

struct FaultingTablePort {
    inner: InMemoryTablePort,
    mode: AtomicU8,
    fail_remaining: AtomicUsize,
    query_attempts: AtomicUsize,
}

impl FaultingTablePort {
    fn new(mode: u8, fail_count: usize) -> Self {
        Self {
            inner: InMemoryTablePort::new(),
            mode: AtomicU8::new(mode),
            fail_remaining: AtomicUsize::new(fail_count),
            query_attempts: AtomicUsize::new(0),
        }
    }

    fn set_mode(&self, mode: u8, fail_count: usize) {
        self.fail_remaining.store(fail_count, Ordering::SeqCst);
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn query_attempts(&self) -> usize {
        self.query_attempts.load(Ordering::SeqCst)
    }
}

impl TablePort for FaultingTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query_attempts.fetch_add(1, Ordering::SeqCst);
        match self.mode.load(Ordering::SeqCst) {
            MODE_OK => self.inner.query(req),
            MODE_RESOURCE_EXHAUSTED_N => {
                let prev =
                    self.fail_remaining
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
                if prev.is_ok() {
                    Err(Error::ResourceExhausted("RPC workers are busy".into()))
                } else {
                    self.inner.query(req)
                }
            }
            MODE_ALWAYS_RESOURCE_EXHAUSTED => {
                Err(Error::ResourceExhausted("RPC workers are busy".into()))
            }
            MODE_BACKEND_ERROR => Err(Error::backend_message("storage engine failure")),
            MODE_INVALID_ARG => Err(Error::InvalidArgument("bad key expression".into())),
            _ => self.inner.query(req),
        }
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.inner.transact_write(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

fn broker_with(
    table: &Arc<FaultingTablePort>,
    clock: &Arc<MockClock>,
    tune: impl FnOnce(&mut PubSubConfig),
) -> Arc<PubSubBroker> {
    let mut cfg = PubSubConfig::new("pod-a", TABLE_ID);
    cfg.poll_interval = Duration::from_millis(20);
    cfg.poll_jitter_bps = 2_000;
    tune(&mut cfg);
    PubSubBroker::new(cfg, Arc::clone(table) as _, Arc::clone(clock) as _)
}

#[tokio::test]
async fn activation_retries_resource_exhausted_and_counts_exact_retries() {
    const N: usize = 5;
    let table = Arc::new(FaultingTablePort::new(MODE_RESOURCE_EXHAUSTED_N, N));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = Duration::from_secs(2);
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    let acks = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .expect("activation must succeed after N back-pressure retries");
    assert_eq!(acks.len(), 1);
    assert_eq!(broker.counters().activation_backpressure_retries, N as u64);
    assert!(
        table.query_attempts() > N,
        "expected more than {N} query attempts, got {}",
        table.query_attempts()
    );

    broker.shutdown().await;
}

#[tokio::test]
async fn activation_non_backpressure_error_fails_immediately_without_retry() {
    for mode in [MODE_BACKEND_ERROR, MODE_INVALID_ARG] {
        let table = Arc::new(FaultingTablePort::new(mode, 0));
        let clock = Arc::new(MockClock::new(T0));
        let broker = broker_with(&table, &clock, |cfg| {
            cfg.activation_timeout = Duration::from_secs(2);
        });

        let scope = PubSubScope::new("tenant-a", "default");
        let sub = broker.register_subscriber(scope).await.unwrap();
        let err = broker
            .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RespValue::error("ERR pubsub subscription activation failed; retry"),
            "non-back-pressure error (mode={mode}) must fail with QueryFailed"
        );
        assert_eq!(
            table.query_attempts(),
            1,
            "non-back-pressure error must not retry"
        );
        assert_eq!(broker.counters().activation_backpressure_retries, 0);
        assert_eq!(broker.subscription_count(sub.id()).await, Some(0));

        broker.shutdown().await;
    }
}

#[tokio::test]
async fn activation_persistent_resource_exhausted_times_out_within_deadline() {
    let timeout = Duration::from_millis(120);
    let max_backoff_step = Duration::from_millis(200);
    let table = Arc::new(FaultingTablePort::new(MODE_ALWAYS_RESOURCE_EXHAUSTED, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.activation_timeout = timeout;
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    let started = Instant::now();
    let err = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    assert_eq!(
        err,
        RespValue::error("ERR pubsub subscription activation timed out; retry")
    );
    assert!(
        elapsed <= timeout + max_backoff_step,
        "activation timeout took {elapsed:?}, exceeding {:?} + {:?}",
        timeout,
        max_backoff_step
    );
    assert!(
        broker.counters().activation_backpressure_retries >= 1,
        "expected at least one back-pressure retry before timeout"
    );
    assert_eq!(broker.subscription_count(sub.id()).await, Some(0));

    broker.shutdown().await;
}

#[tokio::test]
async fn steady_state_backpressure_skips_tick_without_incrementing_activation_counter() {
    let table = Arc::new(FaultingTablePort::new(MODE_OK, 0));
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with(&table, &clock, |cfg| {
        cfg.poll_interval = Duration::from_millis(10);
        cfg.poll_jitter_bps = 0;
    });

    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap();
    assert_eq!(broker.counters().activation_backpressure_retries, 0);

    let before = table.query_attempts();
    table.set_mode(MODE_RESOURCE_EXHAUSTED_N, 3);

    // Wait for at least 4 steady-state ticks (3 back-pressure skips + 1 recovery).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while table.query_attempts() < before + 4 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "steady-state poller did not advance past back-pressure ticks"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert!(!sub.is_disconnected());
    assert_eq!(
        broker.counters().activation_backpressure_retries,
        0,
        "steady-state back-pressure must not increment activation_backpressure_retries"
    );

    broker.shutdown().await;
}
