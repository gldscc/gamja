#![forbid(unsafe_code)]
//! S3 protocol adapter. Storage state is accessed only through ObjectService.

pub mod authentication;
pub mod bucket;
pub mod multipart;
pub mod object;
pub mod server;
#[cfg(test)]
pub(crate) mod test_support;

pub use authentication::policy::Policy;
pub use authentication::provider::{CredentialProvider, RequestCredential, SigningCredential};
pub use server::{
    Config, Credential, Gateway, HttpMiddleware, MemoryReserve, MiddlewareDecision,
    MiddlewareError, PersistentState, RequestMeta, RequestScope, S3AdmissionConfig, S3LimitsConfig,
    S3MultipartConfig, S3SecurityConfig, current_request_scope, with_request_scope_async,
    with_request_scope_sync,
};
