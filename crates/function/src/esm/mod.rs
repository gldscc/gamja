//! Event Source Mapping (ESM) records, source-agnostic supervisor, and SQS pull poller.
#![forbid(unsafe_code)]

pub mod poller;
pub mod record;
pub mod schedule;
pub mod sqs;
pub mod sqs_codec;
pub mod supervisor;
mod worker;

pub use poller::{EventSourcePoller, PollOutcome};
pub use record::{
    EsmLease, EventSource, EventSourceMappingRecord, EventSourceMappingState, FunctionResponseType,
    LeasedEventSourceMapping, Schedule,
};
pub use sqs::{SqsEventSourcePoller, SqsPollerConfig, SqsPollerRuntime};
pub use sqs_codec::{
    SqsWireMessage, SqsWireMessageAttribute, build_sqs_event_payload, compute_deletable_messages,
};
pub use supervisor::{EsmSupervisor, EsmSupervisorConfig};
