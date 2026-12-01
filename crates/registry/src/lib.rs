#![forbid(unsafe_code)]
//! Embedded OCI Distribution protocol adapter over object/state service contracts.
pub mod authentication;
mod blob;
mod cdc;
pub mod console;
mod discovery;
mod manifest;
pub mod projection;
mod server;
mod storage;
mod upload;
pub mod wire;
pub use authentication::{Action, Authorizer};
pub use projection::{OciProjectionOptions, extract_oci_projection_spec};
pub use server::{Config, Gateway, MemoryReserve, PersistentState};
