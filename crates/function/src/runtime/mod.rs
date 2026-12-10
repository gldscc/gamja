//! Isolated V8 execution and the execution role's platform bridge.
#![forbid(unsafe_code)]

mod bundle;
mod credentials;
mod engine;
mod host;
mod internal_bridge;
mod protocol;
mod sandbox;
mod sandbox_command;
mod services;
mod v8_runtime;
mod worker;

pub use credentials::{EXECUTION_SESSION_SECONDS, ExecutionCredentialCache, RoleAssumer};
pub use internal_bridge::{
    HttpInternalPlatformBridge, InternalGatewayEndpoint, InternalGatewayTransport,
    parse_internal_endpoint,
};
pub use sandbox::{SANDBOX_RSS_OVERHEAD_MIB, SandboxWorkerSpec};
pub use v8_runtime::V8FunctionRuntime;
pub use worker::run_sandbox_worker_stdio;
