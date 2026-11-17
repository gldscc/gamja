//! Authenticated, bounded HTTP/1 adapters for local/private-network storage services.
//! TLS is deliberately not provided here; use loopback or an authenticated TLS proxy.

pub mod client;
pub mod server;
mod wire;

pub use client::{BlobClient, ClientConfig, MetadataClient};
pub use server::{ServerConfig, ServerHandle, start_blob, start_metadata};

#[cfg(test)]
mod tests;
