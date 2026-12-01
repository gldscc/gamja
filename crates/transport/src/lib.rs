#![forbid(unsafe_code)]
//! Authenticated, bounded `GJRPC01` QUIC TLS 1.3 + TCP Mux adapters (`:7000`),
//! `:7443` HTTPS mTLS controller API, and `:9090` zero-dep Prometheus metrics.

pub mod bootstrap;
pub mod client;
pub mod control;
mod control_ops;
pub mod control_shield;
mod control_tables;
pub mod gateway;
pub mod gateway_defaults;
pub mod http_server;
pub mod metrics;
pub mod net;
pub mod pki;
pub mod replication;
pub(crate) mod rpc;
pub mod server;
pub mod supervisor;
mod tls;
mod wire;

pub use bootstrap::{
    ActiveBootstrapMode, BootstrapConfig, BootstrapHandle, BootstrapMode, BootstrapSettings,
    DEFAULT_PKI_DIR, PinnedCaVerifier, PkiMaterial, TlsReloadCallback, agents_to_endpoints,
    bootstrap, pinned_tls_client_config, write_pki_files_atomic,
};
pub use client::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, BlobClient, BlockAdminClient,
    BlockClient, CatalogClient, ClientConfig, CloneCapabilities, DirectoryFetcher, FilesClient,
    MetadataClient, ObjectClient, PooledAgentClient, PooledCatalogClient, PooledFilesClient,
    PooledObjectClient, PooledStateClient, PooledTableClient, StateClient, TableClient,
};
pub use control::{
    ControllerClient, CreateTableReply, CreateTableRequest, DeleteTableReply, DeleteTableRequest,
    DescribeTableReply, DescribeTableRequest, ListTablesReply, ListTablesRequest,
    SplitPartitionReply, SplitPartitionRequest, TableDirectoryRequest,
};
pub use control_shield::{
    DeleteWormRequest, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};
pub use gateway::{
    GatewayCliSpec, GatewayConfig, GatewayRuntime, bootstrap_gateway_async, bootstrap_gateway_sync,
    capture_error, remaining_drain, run_async_gateway, run_async_gateway_with_exit,
    run_daemon_main, run_gateway_cli, run_sync_gateway, shutdown_bootstrap_and_metrics,
    shutdown_bootstrap_and_metrics_async, start_gateway_metrics, wait_shutdown_signal,
};
pub use gateway_defaults::{
    DEFAULT_CONFIG_BYTES, DEFAULT_METRICS_PORT, EnvReader, default_agent_wait_secs,
    default_connections, default_drain_secs, default_metrics_bind, default_nfs_host,
    default_nfs_port, default_public_origin, default_spool_bytes, default_stream_bytes,
    default_stream_count, default_timeout_secs, default_true, default_workers, loopback_addr,
    parse_bool_env, read_bounded_utf8_config, resolve_relative_path, split_csv_entries,
    validate_distinct_metrics_port,
};
pub use http_server::{
    COMPACT_HTTP1_MAX_BUF_SIZE, COMPACT_HTTP1_MAX_HEADERS, DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
    DEFAULT_HTTP1_MAX_BUF_SIZE, DEFAULT_HTTP1_MAX_HEADERS, hardened_http1_api_builder,
    hardened_http1_builder, wait_for_shutdown_signal,
};
pub use metrics::{
    MAX_METRICS_REPLY_BYTES, MetricsServerHandle, MetricsSnapshot, MetricsSource,
    PROMETHEUS_CONTENT_TYPE, PrometheusEncoder, RpcMetrics, RpcMetricsSnapshot, RpcRouteSnapshot,
    TableRpcMetrics, TableTelemetryMetrics, probe_loopback, render_prometheus,
    start_metrics_server,
};
pub use net::{LowLatencyTcpStream, configure_low_latency_tcp};
pub use pki::{
    CaAuthority, CaRootMaterial, DEFAULT_RENEW_BEFORE_SECS, GeneratedKeypair, JOIN_TOKEN_PREFIX,
    JoinToken, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerPrincipal, PeerRole, ROOT_CA_TTL_SECS,
    SignedLeafCert, cert_not_after_unix_secs, cert_pem_not_after_unix_secs, cert_pem_sha256_pin,
    cert_sha256_pin, enroll_pop_message, extract_peer_principal, extract_peer_principal_from_pem,
    generate_keypair_and_pop, generate_root_ca, hash_join_secret, parse_spiffe_uri,
    renew_pop_message, unix_now_ms, unix_now_secs, verify_join_secret, verify_pop,
};
pub use replication::{ReplicationClient, start_replication, start_replication_tls};
pub use rpc::http_json::{
    self, BoxHttpBody, JSON_CONTENT_TYPE, apply_default_security_headers, encode_json_bytes,
    json_response, parse_json_body, parse_optional_json_body, read_bounded_body, read_bounded_json,
};
pub use server::{
    AuthMode, BlockAdminPeer, BlockServices, CatalogServices, ControlPlaneServices,
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse, DataPlaneServices,
    FilesAdmissionHook, FilesDatasetResolver, FilesServices, MemoryReserve, MultiplexServices,
    MultiplexServicesBuilder, ObjectScopeResolver, ObjectServices, ReplicationPlaneServices,
    ServerConfig, ServerHandle, StateNamespaceResolver, StateServices, TableServices,
    TableSplitPort, start_blob, start_block, start_block_tls, start_controller_tls, start_metadata,
    start_multiplex, start_multiplex_tls, start_objects, start_objects_tls,
};
pub use supervisor::{
    BackgroundWorker, ShutdownSignal, SupervisedWorker, TaskSupervisor, WaitOutcome,
};
pub use tls::peer_writer_identity;
pub use wire::table::{is_partition_moved_error, is_partition_retryable_error};

#[cfg(test)]
mod tests;
