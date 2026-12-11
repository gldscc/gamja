//! Durable invocation record store trait and bounded non-blocking async writer.
#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use parking_lot::{Condvar, Mutex};
use tokio::{sync::Notify, task::JoinHandle};

use crate::{FunctionError, FunctionResult, metrics::FunctionMetrics, record::InvocationRecord};

/// Default TTL for `_gamja.function.invocations` rows (7 days in seconds).
pub const DEFAULT_INVOCATION_RECORD_TTL_SECS: u64 = 7 * 86_400;
/// Default bounded channel capacity for the non-blocking invocation record writer.
pub const DEFAULT_INVOCATION_WRITER_CAPACITY: usize = 4_096;

/// Safety bound for waiting on a single in-flight write during synchronous `Drop`.
const DROP_IN_FLIGHT_WAIT: Duration = Duration::from_secs(5);
/// Grace period for the single in-flight write after `shutdown` drain timeout expires.
const SHUTDOWN_IN_FLIGHT_GRACE: Duration = Duration::from_secs(1);

/// Compute the canonical lowercase hex SHA-256 digest of a raw invocation payload.
pub fn payload_digest(payload: &[u8]) -> String {
    model::hex::encode(&model::crypto::sha256(payload))
}

/// Durable persistence port for `_gamja.function.invocations`.
#[async_trait]
pub trait InvocationRecordStore: Send + Sync + 'static {
    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()>;

    async fn list_invocation_records(
        &self,
        namespace: &str,
        function_name: &str,
        limit: usize,
    ) -> FunctionResult<Vec<InvocationRecord>>;

    /// Begin persisting one invocation record and return an owned `'static` future so the
    /// caller does not hold an `Arc<dyn InvocationRecordStore>` across `.await`.
    fn begin_put_invocation_record(
        self: Arc<Self>,
        record: InvocationRecord,
    ) -> Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'static>> {
        Box::pin(async move { self.put_invocation_record(record).await })
    }

    /// Wait asynchronously for any in-flight background blocking work spawned by
    /// [`Self::put_invocation_record`] (e.g. `tokio::task::spawn_blocking`) to finish and release
    /// its store handles, even after the outer async task was cancelled/aborted.
    async fn wait_in_flight(&self) {}

    /// Wait synchronously (up to `timeout`) for any in-flight background blocking work spawned by
    /// [`Self::put_invocation_record`] to finish and release its store handles. Safe to call from
    /// `Drop` even on a `current_thread` Tokio runtime because blocking work runs off-reactor.
    fn wait_in_flight_blocking(&self, _timeout: Duration) {}
}

struct WriterState {
    /// Backing store owned by the writer while open; cleared synchronously on drop/shutdown.
    /// The background consumer never holds a strong reference while idle.
    store: Option<Arc<dyn InvocationRecordStore>>,
    /// Strictly bounded FIFO queue of pending invocation records (`len <= capacity`).
    queue: VecDeque<InvocationRecord>,
    /// Set once the writer is closing or dropped; rejects new records.
    closed: bool,
    /// When `closed` is true, flush queued records before exiting if `true`, else drop them.
    drain_on_close: bool,
    /// True while a consumer task is spawned and has not exited.
    worker_running: bool,
    /// Target `(namespace, function_name)` of the single currently executing persistence write.
    in_flight: Option<(String, String)>,
    /// Active full-function delete fences keyed by `(namespace, function_name)` -> refcount.
    deleting: HashMap<(String, String), usize>,
}

impl WriterState {
    fn is_deleting(&self, namespace: &str, function_name: &str) -> bool {
        self.deleting
            .iter()
            .any(|((ns, name), count)| *count > 0 && ns == namespace && name == function_name)
    }
}

struct WriterShared {
    state: Mutex<WriterState>,
    wake: Notify,
    idle_notify: Notify,
    idle_cv: Condvar,
    metrics: Arc<FunctionMetrics>,
    capacity: usize,
}

/// RAII fence held across a full-function delete so the writer cannot persist queued or newly
/// enqueued records for that function while or after its rows are deleted.
pub struct FunctionDeleteGuard {
    shared: Arc<WriterShared>,
    key: (String, String),
}

impl Drop for FunctionDeleteGuard {
    fn drop(&mut self) {
        let should_wake = {
            let mut state = self.shared.state.lock();
            if let Some(count) = state.deleting.get_mut(&self.key) {
                *count -= 1;
                if *count == 0 {
                    state.deleting.remove(&self.key);
                }
            }
            !state.queue.is_empty()
        };
        if should_wake {
            self.shared.wake.notify_one();
        }
    }
}

/// Non-blocking bounded writer that persists [`InvocationRecord`]s asynchronously.
///
/// Ownership belongs to [`crate::FunctionService`]:
/// - Calling [`BoundedInvocationWriter::try_record`] never awaits or blocks; when the bounded queue
///   is full, the record is dropped and `function_invocation_records_dropped_total` is incremented.
/// - The background consumer holds the store handle only while actively executing a single write,
///   never while idle.
/// - On [`BoundedInvocationWriter::shutdown`] or [`Drop`], bounded work is flushed or dropped and
///   the backing store handle is released before returning.
pub struct BoundedInvocationWriter {
    shared: Arc<WriterShared>,
    ttl_secs: u64,
    // Lock ordering: `task` -> `shared.state`. Never acquire `task` while holding `shared.state`.
    task: Mutex<Option<JoinHandle<()>>>,
}

impl BoundedInvocationWriter {
    /// Create a bounded writer backed by `store`. The consumer task starts lazily on the first
    /// accepted record inside a Tokio runtime so idle services never retain background tasks.
    pub fn new(
        store: Arc<dyn InvocationRecordStore>,
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        Self::with_store(Some(store), capacity, ttl_secs, metrics)
    }

    /// Create a writer with no consumer (for deterministic saturation tests).
    pub fn detached_for_test(
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        Self::with_store(None, capacity, ttl_secs, metrics)
    }

    fn with_store(
        store: Option<Arc<dyn InvocationRecordStore>>,
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        let shared = Arc::new(WriterShared {
            state: Mutex::new(WriterState {
                store,
                queue: VecDeque::new(),
                closed: false,
                drain_on_close: false,
                worker_running: false,
                in_flight: None,
                deleting: HashMap::new(),
            }),
            wake: Notify::new(),
            idle_notify: Notify::new(),
            idle_cv: Condvar::new(),
            metrics,
            capacity: capacity.max(1),
        });
        Self {
            shared,
            ttl_secs,
            task: Mutex::new(None),
        }
    }

    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    fn ensure_spawned(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut task_slot = self.task.lock();
        let should_spawn = {
            let mut state = self.shared.state.lock();
            if state.closed || state.worker_running || state.store.is_none() {
                false
            } else {
                state.worker_running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        *task_slot = Some(handle.spawn(run_consumer(Arc::clone(&self.shared))));
    }

    /// Enqueue one invocation record without blocking. Returns `false` if dropped due to saturation,
    /// writer shutdown, or an active delete fence for the record's function.
    pub fn try_record(&self, record: InvocationRecord) -> bool {
        let should_spawn = {
            let mut state = self.shared.state.lock();
            if state.is_deleting(&record.namespace, &record.function_name) {
                return false;
            }
            if state.closed || state.queue.len() >= self.shared.capacity {
                self.shared.metrics.inc_invocation_records_dropped();
                return false;
            }
            state.queue.push_back(record);
            !state.worker_running && state.store.is_some()
        };
        if should_spawn {
            self.ensure_spawned();
        }
        self.shared.wake.notify_one();
        true
    }

    /// Fence a function before deleting its metadata rows: purges any queued invocation records
    /// for `(namespace, function_name)`, rejects newly arriving records while the returned guard
    /// is held, and waits for any already in-flight write for that function to finish.
    pub async fn begin_delete(&self, namespace: &str, function_name: &str) -> FunctionDeleteGuard {
        let key = (namespace.to_owned(), function_name.to_owned());
        {
            let mut state = self.shared.state.lock();
            *state.deleting.entry(key.clone()).or_insert(0) += 1;
            state
                .queue
                .retain(|r| !(r.namespace == namespace && r.function_name == function_name));
        }
        let guard = FunctionDeleteGuard {
            shared: Arc::clone(&self.shared),
            key,
        };
        loop {
            let notified = self.shared.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.shared.state.lock();
                let still_in_flight = state
                    .in_flight
                    .as_ref()
                    .is_some_and(|(ns, name)| ns == namespace && name == function_name);
                if !still_in_flight {
                    break;
                }
            }
            notified.await;
        }
        guard
    }

    /// Flush bounded queued invocation records up to `timeout`, then drop any remaining queued
    /// work and release the backing store handle before returning.
    pub async fn shutdown(&self, timeout: Duration) {
        let needs_spawn = {
            let state = self.shared.state.lock();
            !state.closed
                && !state.worker_running
                && state.store.is_some()
                && !state.queue.is_empty()
        };
        if needs_spawn {
            self.ensure_spawned();
        }
        let dropped_store = {
            let mut state = self.shared.state.lock();
            state.closed = true;
            if state.worker_running {
                state.drain_on_close = true;
                None
            } else {
                state.drain_on_close = false;
                state.queue.clear();
                state.store.take()
            }
        };
        drop(dropped_store);
        self.shared.wake.notify_one();

        let Some(mut handle) = self.task.lock().take() else {
            return;
        };
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            let store_for_wait = {
                let mut state = self.shared.state.lock();
                state.drain_on_close = false;
                state.queue.clear();
                state.store.clone()
            };
            self.shared.wake.notify_one();
            if tokio::time::timeout(SHUTDOWN_IN_FLIGHT_GRACE, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
                if let Some(store) = store_for_wait {
                    store.wait_in_flight().await;
                    drop(store);
                }
            }
            let dropped_store = self.shared.state.lock().store.take();
            drop(dropped_store);
        }
    }
}

impl Drop for BoundedInvocationWriter {
    fn drop(&mut self) {
        let (store, was_in_flight) = {
            let mut state = self.shared.state.lock();
            state.closed = true;
            state.drain_on_close = false;
            state.queue.clear();
            (state.store.take(), state.in_flight.is_some())
        };
        self.shared.wake.notify_one();
        self.shared.idle_notify.notify_waiters();

        // When a single write is actively in flight and we are not blocking a current_thread
        // executor that must drive the task, wait for the async consumer to exit cleanly.
        let can_block = tokio::runtime::Handle::try_current()
            .map(|h| h.runtime_flavor() != tokio::runtime::RuntimeFlavor::CurrentThread)
            .unwrap_or(true);
        if can_block && was_in_flight {
            let deadline = Instant::now() + DROP_IN_FLIGHT_WAIT;
            let mut state = self.shared.state.lock();
            while state.in_flight.is_some() {
                if self
                    .shared
                    .idle_cv
                    .wait_until(&mut state, deadline)
                    .timed_out()
                {
                    break;
                }
            }
        }

        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        // Even on a `current_thread` runtime (or after task abort), wait synchronously for any
        // already-spawned blocking persistence thread to finish and drop its store clone before
        // releasing our final `Arc` reference.
        if let Some(store) = store {
            store.wait_in_flight_blocking(DROP_IN_FLIGHT_WAIT);
            drop(store);
        }
    }
}

struct InFlightGuard<'a> {
    shared: &'a WriterShared,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock();
        state.in_flight = None;
        self.shared.idle_cv.notify_all();
        self.shared.idle_notify.notify_waiters();
    }
}

async fn run_consumer(shared: Arc<WriterShared>) {
    loop {
        let notified = shared.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let next = {
                let mut state = shared.state.lock();
                if state.closed && (!state.drain_on_close || state.queue.is_empty()) {
                    state.queue.clear();
                    let dropped_store = state.store.take();
                    state.worker_running = false;
                    shared.idle_cv.notify_all();
                    shared.idle_notify.notify_waiters();
                    drop(state);
                    drop(dropped_store);
                    return;
                }
                let mut picked = None;
                while let Some(record) = state.queue.pop_front() {
                    if state.is_deleting(&record.namespace, &record.function_name) {
                        continue;
                    }
                    if let Some(store) = state.store.clone() {
                        state.in_flight =
                            Some((record.namespace.clone(), record.function_name.clone()));
                        picked = Some((record, store));
                        break;
                    }
                    state.queue.clear();
                    state.worker_running = false;
                    shared.idle_cv.notify_all();
                    shared.idle_notify.notify_waiters();
                    return;
                }
                if picked.is_none()
                    && state.closed
                    && (!state.drain_on_close || state.queue.is_empty())
                {
                    state.queue.clear();
                    let dropped_store = state.store.take();
                    state.worker_running = false;
                    shared.idle_cv.notify_all();
                    shared.idle_notify.notify_waiters();
                    drop(state);
                    drop(dropped_store);
                    return;
                }
                picked
            };

            if let Some((record, store)) = next {
                // `_guard` is declared before `fut` so `fut` drops before clearing `in_flight`
                // and notifying waiters, even on panic or task cancellation. `store` is consumed
                // synchronously by `begin_put_invocation_record` so `run_consumer` holds zero
                // strong store references across `.await`.
                let _guard = InFlightGuard { shared: &shared };
                let fut = store.begin_put_invocation_record(record);
                let result = fut.await;
                drop(_guard);
                match result {
                    Ok(()) | Err(FunctionError::ResourceNotFound(_)) => {}
                    Err(err) => {
                        model::log::warn(
                            "function",
                            "failed to persist function invocation record",
                            &[model::log::Field::str("error", err.detail())],
                        );
                    }
                }
                continue;
            }
        }

        notified.await;
    }
}
