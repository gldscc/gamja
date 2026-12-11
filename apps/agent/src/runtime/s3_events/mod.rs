//! Per-shard durable commit-time S3 object-event outbox dispatcher (`\x82s3evt/`).
//!
//! Each healthy Primary [`pool::MicroStoreShard`] runs one independent dispatcher worker that
//! drains events committed atomically with object mutations, delivers them to configured
//! `function-trigger` and `auto-rag` subscribers, advances per-subscriber durable cursors under
//! `\x82s3evt_cursor/<subscriber>` only after acknowledgement, and prunes acknowledged or
//! 24-hour expired entries in bounded batches through [`contracts::storage::KvDurabilityPort`].

mod dispatcher;
mod registry;
mod subscribers;

pub use dispatcher::{S3EventDispatcherRuntime, ShardDispatchReport};
pub use registry::{BucketSubscriberConfig, S3EventSubscriberRegistry};
pub use subscribers::{
    FunctionEventInvoker, FunctionInvocation, HttpFunctionEventInvoker, LazyReadonlyAuthority,
};

use contracts::s3_events::{S3_EVENT_SUBSCRIBER_AUTO_RAG, S3_EVENT_SUBSCRIBER_FUNCTION};
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of cumulative S3 object-event outbox dispatcher counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct S3EventMetricsSnapshot {
    pub dispatched_function: u64,
    pub dispatched_auto_rag: u64,
    pub failed_function: u64,
    pub failed_auto_rag: u64,
    pub expired_function: u64,
    pub expired_auto_rag: u64,
    pub pruned_events: u64,
}

/// Lock-free atomic metrics exported on `gamja-agent`'s `:9090/metrics` endpoint.
#[derive(Debug, Default)]
pub struct S3EventDispatcherMetrics {
    pub dispatched_function: AtomicU64,
    pub dispatched_auto_rag: AtomicU64,
    pub failed_function: AtomicU64,
    pub failed_auto_rag: AtomicU64,
    pub expired_function: AtomicU64,
    pub expired_auto_rag: AtomicU64,
    pub pruned_events: AtomicU64,
}

impl S3EventDispatcherMetrics {
    pub fn snapshot(&self) -> S3EventMetricsSnapshot {
        S3EventMetricsSnapshot {
            dispatched_function: self.dispatched_function.load(Ordering::Relaxed),
            dispatched_auto_rag: self.dispatched_auto_rag.load(Ordering::Relaxed),
            failed_function: self.failed_function.load(Ordering::Relaxed),
            failed_auto_rag: self.failed_auto_rag.load(Ordering::Relaxed),
            expired_function: self.expired_function.load(Ordering::Relaxed),
            expired_auto_rag: self.expired_auto_rag.load(Ordering::Relaxed),
            pruned_events: self.pruned_events.load(Ordering::Relaxed),
        }
    }

    /// Render Prometheus/OpenMetrics lines appended to `gamja-agent` `/metrics`.
    pub fn render_openmetrics(&self) -> String {
        let s = self.snapshot();
        format!(
            "# HELP s3_events_expired_total Durable S3 object-event outbox entries expired past retention before delivery.\n\
             # TYPE s3_events_expired_total counter\n\
             s3_events_expired_total{{subscriber=\"{S3_EVENT_SUBSCRIBER_FUNCTION}\"}} {}\n\
             s3_events_expired_total{{subscriber=\"{S3_EVENT_SUBSCRIBER_AUTO_RAG}\"}} {}\n\
             # HELP s3_events_dispatched_total Durable S3 object-event outbox entries acknowledged by subscribers.\n\
             # TYPE s3_events_dispatched_total counter\n\
             s3_events_dispatched_total{{subscriber=\"{S3_EVENT_SUBSCRIBER_FUNCTION}\"}} {}\n\
             s3_events_dispatched_total{{subscriber=\"{S3_EVENT_SUBSCRIBER_AUTO_RAG}\"}} {}\n\
             # HELP s3_events_pruned_total Durable S3 object-event outbox entries pruned after delivery or expiration.\n\
             # TYPE s3_events_pruned_total counter\n\
             s3_events_pruned_total {}\n",
            s.expired_function,
            s.expired_auto_rag,
            s.dispatched_function,
            s.dispatched_auto_rag,
            s.pruned_events,
        )
    }
}
