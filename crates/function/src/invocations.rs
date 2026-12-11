//! Durable invocation record store trait and bounded non-blocking async writer.
#![forbid(unsafe_code)]

use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::{FunctionResult, metrics::FunctionMetrics, record::InvocationRecord};

/// Default TTL for `_gamja.function.invocations` rows (7 days in seconds).
pub const DEFAULT_INVOCATION_RECORD_TTL_SECS: u64 = 7 * 86_400;
/// Default bounded channel capacity for the non-blocking invocation record writer.
pub const DEFAULT_INVOCATION_WRITER_CAPACITY: usize = 4_096;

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
}

type PendingWriter = (
    mpsc::Receiver<InvocationRecord>,
    Arc<dyn InvocationRecordStore>,
);

/// Non-blocking bounded writer that persists [`InvocationRecord`]s asynchronously.
///
/// Calling [`BoundedInvocationWriter::try_record`] never awaits or blocks; when the bounded queue
/// is full, the record is dropped and `function_invocation_records_dropped_total` is incremented.
#[derive(Clone)]
pub struct BoundedInvocationWriter {
    tx: mpsc::Sender<InvocationRecord>,
    metrics: Arc<FunctionMetrics>,
    ttl_secs: u64,
    pending_rx: Arc<Mutex<Option<PendingWriter>>>,
}

impl BoundedInvocationWriter {
    /// Create a bounded writer backed by `store`. If called inside a Tokio runtime, the background
    /// consumer task starts immediately; otherwise it starts lazily on the first async record.
    pub fn new(
        store: Arc<dyn InvocationRecordStore>,
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> Self {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let writer = Self {
            tx,
            metrics,
            ttl_secs,
            pending_rx: Arc::new(Mutex::new(Some((rx, store)))),
        };
        writer.ensure_spawned();
        writer
    }

    /// Create a writer whose consumer is intentionally never spawned (for deterministic saturation tests).
    pub fn detached_for_test(
        capacity: usize,
        ttl_secs: u64,
        metrics: Arc<FunctionMetrics>,
    ) -> (Self, mpsc::Receiver<InvocationRecord>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let writer = Self {
            tx,
            metrics,
            ttl_secs,
            pending_rx: Arc::new(Mutex::new(None)),
        };
        (writer, rx)
    }

    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    fn ensure_spawned(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Some((mut rx, store)) = self.pending_rx.lock().take() else {
            return;
        };
        handle.spawn(async move {
            while let Some(record) = rx.recv().await {
                if let Err(err) = store.put_invocation_record(record).await {
                    model::log::warn(
                        "function",
                        "failed to persist function invocation record",
                        &[model::log::Field::str("error", err.detail())],
                    );
                }
            }
        });
    }

    /// Enqueue one invocation record without blocking. Returns `false` if dropped due to saturation.
    pub fn try_record(&self, record: InvocationRecord) -> bool {
        if self.pending_rx.lock().is_some() {
            self.ensure_spawned();
        }
        match self.tx.try_send(record) {
            Ok(()) => true,
            Err(_) => {
                self.metrics.inc_invocation_records_dropped();
                false
            }
        }
    }
}
