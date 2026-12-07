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
pub mod ports;
pub mod record;
pub mod runtime;
pub mod service;
pub mod store;

pub use aws::error::{LambdaError, LambdaResult};
pub use service::LambdaService;
