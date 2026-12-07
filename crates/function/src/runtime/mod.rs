//! Isolated V8 execution and the execution role's platform bridge.
#![forbid(unsafe_code)]

mod bundle;
mod credentials;
mod host;
mod internal_bridge;
mod v8_runtime;

pub use credentials::{AuthorityRoleAssumer, ExecutionCredentialCache, RoleAssumer};
pub use internal_bridge::HttpInternalPlatformBridge;
pub use v8_runtime::V8FunctionRuntime;
