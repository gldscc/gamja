//! Durable Lambda metadata and code bundle adapters.
#![forbid(unsafe_code)]

mod children;
mod cleanup;
mod code;
mod event_invoke_config;
mod metadata;
mod rows;
mod sqs_queue;

pub use code::ObjectCodeBundleStore;
pub use metadata::PlatformFunctionMetadataStore;
pub use sqs_queue::{LAMBDA_INTERNAL_SQS_NAMESPACE, SqsAsyncInvocationQueue};

fn service_error(error: impl std::fmt::Display) -> crate::LambdaError {
    crate::LambdaError::Service(error.to_string())
}
