//! Authenticated, bounded HTTP/1 adapters. Owner ports can authenticate peers with direct TLS.

pub mod client;
pub mod control;
pub mod replication;
pub mod server;
mod tls;
mod wire;

pub use client::{
    BlobClient, BlockAdminClient, BlockClient, ClientConfig, MetadataClient, ObjectClient,
};
pub use replication::{ReplicationClient, start_replication, start_replication_tls};
pub use server::{
    BlockAdminPeer, ServerConfig, ServerHandle, start_blob, start_block, start_block_tls,
    start_metadata, start_objects, start_objects_tls,
};
pub use tls::peer_writer_identity;

#[cfg(test)]
mod tests;
