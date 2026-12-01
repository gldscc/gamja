#![forbid(unsafe_code)]
//! Bounded P2 (`io::Class::Background`) Auto-RAG runtime, object reader, and
//! `__gamja_auto_rag` `StateStore` RPC dispatcher for `apps/agent`.

mod reader;
mod runtime;
mod state_handler;

pub use reader::{AutoRagObjectReader, CatalogAutoRagObjectReader};
pub use runtime::{AutoRagQueueStats, AutoRagRuntime};
pub use state_handler::AutoRagStateHandler;

use std::time::Duration;

/// State namespace exposing async Auto-RAG event ingestion & status RPCs over `:7000`.
pub const AUTO_RAG_STATE_NS: &str = "__gamja_auto_rag";

/// Default bounded capacity for the P2 Auto-RAG event queue.
pub const DEFAULT_AUTO_RAG_QUEUE_CAPACITY: usize = 1024;

/// Default maximum queued events processed per P2 worker tick.
pub const DEFAULT_AUTO_RAG_BATCH_LIMIT: usize = 32;

/// Helper used in worker loop and tests.
pub(crate) fn auto_rag_worker_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        Duration::ZERO
    } else {
        configured.max(Duration::from_millis(5))
    }
}
