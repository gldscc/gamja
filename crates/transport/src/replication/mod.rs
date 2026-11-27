//! Authenticated, bounded TCP / mTLS wire transport for Gamja's 2-Tier Asymmetric
//! Replication protocol.
//!
//! - **Tier 1 (Quorum)**: `ReplicateBatch` (streaming upload up to 8 MiB), `ReadFence`,
//!   and `FetchLog` (framed `GAMJAB01` stream up to 4 MiB).
//! - **Tier 2 (Erasure Shards)**: `PutShard` (streaming upload with O(64 KiB) server RAM),
//!   `GetShard` / `GetShardRange` (framed 64 KiB `GAMJAB01` streaming), `HeadShard`
//!   (with optional on-disk BLAKE3 scrub), and `DeleteShard`.

mod client;
pub(crate) mod server;
mod wire;

#[cfg(test)]
mod tests;

pub use client::ReplicationClient;

use crate::{ServerConfig, ServerHandle};
use contracts::replication::{QuorumReplica, ShardStore};
use model::Result;
use std::sync::Arc;

/// Start a loopback-only plaintext replication RPC server serving Tier 1 Quorum,
/// Tier 2 ShardStore, or both multiplexed on one listener.
///
/// Fails closed if `config.bind` is not a loopback address.
pub fn start_replication(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    shards: Option<Arc<dyn ShardStore>>,
) -> Result<ServerHandle> {
    crate::server::start_replication_server(config, quorum, shards, None)
}

/// Start an mTLS-authenticated replication RPC server serving Tier 1 Quorum,
/// Tier 2 ShardStore, or both multiplexed on one listener.
pub fn start_replication_tls(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    shards: Option<Arc<dyn ShardStore>>,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    let quic_tls = crate::tls::server_rpc_config(certificate_pem, key_pem, client_ca_pem, false)?;
    crate::server::start_replication_server(config, quorum, shards, Some((tls, quic_tls)))
}
