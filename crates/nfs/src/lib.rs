#![forbid(unsafe_code)]
//! NFSv4.0 over TCP. Persistent filesystem identities are provided by the backend.
#[cfg(test)]
extern crate self as nfs;
pub mod filesystem;
pub mod remote;
mod replay_log;
pub mod rpc;
pub mod server;
pub mod state;
pub mod wire;

pub use filesystem::{
    Attributes, DirectoryEntry, DirectoryPage, FileSystem, Kind, PreparedWriteBatch, SetAttributes,
    Time,
};
pub use server::{BatchStats, Config, PairStats, RunningServer, Server};
pub use state::{HandoffToken, copy_cold_identity, frozen_handoff, pending_handoff};
pub use wire::{NfsError, Result};
