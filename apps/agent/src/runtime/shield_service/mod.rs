#![forbid(unsafe_code)]
//! `ObjectService` wrapper and `/v1/shield/*` RPC handler for `gamja-agent`.

mod object_service;
mod rpc;
mod worm;

#[cfg(test)]
mod lock_identity_tests;
#[cfg(test)]
mod mutation_tests;
#[cfg(test)]
mod tests;

pub use object_service::ShieldObjectService;
pub use rpc::AgentShieldRpc;
