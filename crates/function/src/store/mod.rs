//! Durable Lambda metadata and code bundle adapters.
#![forbid(unsafe_code)]

mod children;
mod cleanup;
mod code;
mod metadata;
mod rows;

pub use code::ObjectCodeBundleStore;
pub use metadata::PlatformFunctionMetadataStore;

fn service_error(error: impl std::fmt::Display) -> crate::LambdaError {
    crate::LambdaError::Service(error.to_string())
}
