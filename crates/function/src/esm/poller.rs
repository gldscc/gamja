//! Source-agnostic Event Source Mapping poller contract.
//!
//! Phase 3 implements [`crate::esm::SqsEventSourcePoller`]; Phase 6 (Table Streams) plugs into
//! the exact same [`EventSourcePoller`] trait and [`crate::esm::EsmSupervisor`] lifecycle.

use super::record::EventSourceMappingRecord;
use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

/// Outcome of one poll-invoke-settle cycle returned to [`crate::esm::EsmSupervisor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollOutcome {
    /// Poll returned no records; continue polling immediately without changing `last_processing_result`.
    Idle,
    /// One batch was processed and settled cleanly; record `processing_result` (e.g. `"OK"`).
    Processed { processing_result: String },
    /// Poll, invocation, or settlement failed; back off exponentially and record `processing_result`.
    Error { processing_result: String },
}

/// Source-agnostic pull poller supervised by [`crate::esm::EsmSupervisor`].
#[async_trait]
pub trait EventSourcePoller: Send + Sync + 'static {
    /// Whether this poller handles `event_source_arn` (e.g. `arn:gamja:sqs:...`).
    fn supports(&self, event_source_arn: &str) -> bool;

    /// Execute one poll-invoke-settle cycle for `mapping`, respecting `cancel`.
    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome;
}
