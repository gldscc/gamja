//! Authenticated, bounded HTTP/1 adapters. Owner ports can authenticate peers with direct TLS
//! and single-port `:7000` SPIFFE mTLS multiplexing, plus `:9090` zero-dep Prometheus metrics.

pub mod client;
pub mod control;
pub mod metrics;
pub mod pki;
pub mod replication;
pub mod server;
mod tls;
mod wire;

pub use client::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, BlobClient, BlockAdminClient,
    BlockClient, CatalogClient, ClientConfig, CloneCapabilities, FilesClient, MetadataClient,
    ObjectClient, StateClient,
};
pub use metrics::{
    MAX_METRICS_REPLY_BYTES, MetricsServerHandle, MetricsSnapshot, MetricsSource,
    PROMETHEUS_CONTENT_TYPE, RpcMetrics, RpcMetricsSnapshot, RpcRouteSnapshot, render_prometheus,
    start_metrics_server,
};
pub use pki::{
    PeerPrincipal, PeerRole, extract_optional_peer_principal, extract_peer_principal,
    extract_peer_principal_from_pem, parse_spiffe_uri,
};
pub use replication::{ReplicationClient, start_replication, start_replication_tls};
pub use server::{
    AuthMode, BlockAdminPeer, BlockServices, CatalogServices, FilesAdmissionHook,
    FilesDatasetResolver, FilesServices, MemoryReserve, MultiplexServices, ObjectScopeResolver,
    ObjectServices, ServerConfig, ServerHandle, StateNamespaceResolver, StateServices, start_blob,
    start_block, start_block_tls, start_metadata, start_multiplex, start_multiplex_tls,
    start_objects, start_objects_tls,
};
pub use tls::peer_writer_identity;

#[cfg(test)]
mod tests;
