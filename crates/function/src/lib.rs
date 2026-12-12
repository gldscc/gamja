//! AWS Lambda-compatible function service: the single authority for Gamja's Lambda wire schema,
//! routing/IAM classification, function lifecycle, and the ports its backends implement.
//!
//! - [`aws`]: REST-JSON DTOs, error taxonomy, validation, and the HTTP router.
//! - [`record`]: persisted records and their pure state transitions.
//! - [`ports`]: metadata, code bundle, runtime, and internal platform bridge traits.
//! - [`service`]: lifecycle orchestration over those ports.
//! - [`store`]: durable metadata and code bundle adapters.
//! - [`runtime`]: V8 isolate runtime adapter.
#![forbid(unsafe_code)]

pub mod aws;
pub mod dlq;
pub mod esm;
pub mod history;
pub mod invocations;
pub mod metrics;
pub mod ports;
pub mod record;
pub mod runtime;
pub mod service;
pub mod store;

pub use aws::error::{FunctionError, FunctionResult};
pub use service::FunctionService;

/// Generate a random RFC 4122 version 4 UUID for Function requests and revisions.
pub fn new_uuid_v4() -> FunctionResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| FunctionError::Service(format!("generate Function UUID: {e}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(contracts::rdb::types::format_uuid(bytes))
}
