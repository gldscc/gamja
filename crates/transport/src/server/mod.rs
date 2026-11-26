mod agent;
pub(crate) mod auth;
mod blob;
mod block;
mod catalog;
mod files;
pub(crate) mod limits;
mod metadata;
mod objects;
pub(crate) mod rbac;
mod state;
pub(crate) mod work;

pub use rbac::AuthMode;

use crate::{
    metrics::{RpcMetrics, RpcRoute},
    pki::{PeerPrincipal, extract_peer_principal},
    wire,
};
use bytes::Bytes;
use contracts::{
    BlobPort, NamespacePort, ObjectService, StateStore,
    agent::AgentAdmin,
    block::{BlockAdmin, BlockOwner, ReadySectorPairing},
    containers::{Directory, UploadActivity},
    files::FilesPort,
    replication::{QuorumReplica, ShardStore},
};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Method, Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{DatasetId, Error, Result, io::Class};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    num::NonZeroU64,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, Semaphore, oneshot},
};

pub struct ServerConfig {
    pub bind: SocketAddr,
    pub token: String,
    pub auth_mode: AuthMode,
    pub(crate) loopback_bearer: bool,
    /// Only honored in direct `GAMJA_AGENT` mode when `Console` is explicitly allowed admin ops.
    pub allow_console_admin: bool,
    pub max_connections: usize,
    pub max_workers: usize,
    pub max_stream_bytes: u64,
    pub request_timeout: Duration,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Durable ownership proof exposed by the Objects listener's authenticated probe.
    pub object_activation_digest: Option<[u8; 32]>,
    pub block_admin: Option<BlockAdminPeer>,
}

#[derive(Clone)]
pub struct BlockAdminPeer {
    pub identity: [u8; 16],
    pub owner: Arc<dyn BlockAdmin>,
    /// The server memory callback charges inbound bodies to this admin owner's Store.
    pub input_reserved: bool,
}

impl BlockAdminPeer {
    /// Role-authorized BlockAdmin mount for mTLS SPIFFE RBAC (`CsiController | Controller | CliAdmin`).
    pub fn role_authorized(owner: Arc<dyn BlockAdmin>, input_reserved: bool) -> Self {
        Self {
            identity: [0; 16],
            owner,
            input_reserved,
        }
    }
}

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send + Sync>> + Send + Sync;

impl ServerConfig {
    /// Loopback-only plaintext bearer configuration for local dev/test listeners.
    pub fn loopback(port: u16, token: impl Into<String>) -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token: token.into(),
            auth_mode: AuthMode::MtlsPrincipal,
            loopback_bearer: true,
            allow_console_admin: false,
            max_connections: 16,
            max_workers: 4,
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            node_credits: None,
            memory_reserve: None,
            object_activation_digest: None,
            block_admin: None,
        }
    }

    /// Cluster default configuration: SPIFFE mTLS principal + role/scope RBAC, no bearer token.
    pub fn mtls(bind: SocketAddr) -> Self {
        Self {
            bind,
            token: String::new(),
            auth_mode: AuthMode::MtlsPrincipal,
            loopback_bearer: false,
            allow_console_admin: false,
            max_connections: 64,
            max_workers: 8,
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            node_credits: None,
            memory_reserve: None,
            object_activation_digest: None,
            block_admin: None,
        }
    }

    pub(crate) fn requires_bearer(&self) -> bool {
        self.loopback_bearer || self.auth_mode.requires_bearer()
    }

    pub(crate) fn enforces_role_rbac(&self) -> bool {
        !self.loopback_bearer && self.auth_mode.enforces_role_rbac()
    }

    fn validate(&self, services: &MultiplexServices, has_tls: bool) -> Result<()> {
        if has_tls {
            if self.loopback_bearer {
                return Err(Error::InvalidArgument(
                    "TLS listener requires ServerConfig::mtls (loopback bearer mode cannot be used with TLS)",
                ));
            }
            if self.auth_mode.requires_bearer() {
                auth::validate_token(&self.token)?;
            }
        } else {
            if !self.loopback_bearer {
                return Err(Error::InvalidArgument(
                    "mTLS authentication mode requires TLS credentials",
                ));
            }
            if !self.bind.ip().is_loopback() {
                return Err(Error::InvalidArgument(
                    "plaintext bearer listener requires a loopback bind address",
                ));
            }
            auth::validate_token(&self.token)?;
        }
        let block_admin = services.block_admin.as_ref().or(self.block_admin.as_ref());
        if let Some(admin) = block_admin {
            if self.memory_reserve.is_none() && admin.input_reserved {
                return Err(Error::InvalidArgument(
                    "Block import input reservation is missing",
                ));
            }
            if !has_tls {
                return Err(Error::InvalidArgument(
                    "Block administration requires an explicitly authorized mTLS peer",
                ));
            }
            if admin.identity == [0; 16] && !self.enforces_role_rbac() {
                return Err(Error::InvalidArgument(
                    "Block administration requires an explicitly authorized mTLS peer",
                ));
            }
            if services.block.is_none() && self.block_admin.is_some() {
                return Err(Error::InvalidArgument(
                    "Block administration requires a Block owner service",
                ));
            }
        }
        if self.max_connections == 0
            || self.max_connections > 1024
            || self.max_workers == 0
            || self.max_workers > 64
            || self.request_timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC connection, worker, timeout or stream limit",
            ));
        }
        Ok(())
    }
}

pub type ObjectScopeResolver = dyn Fn(&str) -> Result<Arc<dyn ObjectService>> + Send + Sync;
pub type StateNamespaceResolver = dyn Fn(&str) -> Result<Arc<dyn StateStore>> + Send + Sync;
pub type FilesDatasetResolver = dyn Fn(DatasetId) -> Result<Arc<dyn FilesPort>> + Send + Sync;
pub type FilesAdmissionHook = dyn Fn(DatasetId) -> Result<Box<dyn Send + Sync>> + Send + Sync;

/// Scoped object backends served under `/v1/objects*`.
#[derive(Clone, Default)]
pub struct ObjectServices {
    pub epoch: Option<NonZeroU64>,
    pub default_scope: Option<Arc<dyn ObjectService>>,
    pub scopes: BTreeMap<String, Arc<dyn ObjectService>>,
    pub resolver: Option<Arc<ObjectScopeResolver>>,
}

impl ObjectServices {
    pub fn single(service: Arc<dyn ObjectService>, epoch: NonZeroU64) -> Self {
        Self {
            epoch: Some(epoch),
            default_scope: Some(service),
            scopes: BTreeMap::new(),
            resolver: None,
        }
    }

    pub fn scoped() -> Self {
        Self::default()
    }

    pub fn with_epoch(mut self, epoch: NonZeroU64) -> Self {
        self.epoch = Some(epoch);
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>, service: Arc<dyn ObjectService>) -> Self {
        self.scopes.insert(scope.into(), service);
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<ObjectScopeResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    fn resolve(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
        if let Some(svc) = self.scopes.get(scope) {
            return Ok(svc.clone());
        }
        if let Some(resolver) = &self.resolver {
            return resolver(scope);
        }
        if scope == "user"
            && let Some(default) = &self.default_scope
        {
            return Ok(default.clone());
        }
        Err(Error::InvalidArgument("unknown object scope"))
    }
}

/// Namespaced state stores served under `/v1/state`.
#[derive(Clone, Default)]
pub struct StateServices {
    pub namespaces: BTreeMap<String, Arc<dyn StateStore>>,
    pub resolver: Option<Arc<StateNamespaceResolver>>,
}

impl StateServices {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_namespace(mut self, ns: impl Into<String>, store: Arc<dyn StateStore>) -> Self {
        self.namespaces.insert(ns.into(), store);
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<StateNamespaceResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    fn resolve(&self, namespace: &str) -> Result<Arc<dyn StateStore>> {
        if let Some(store) = self.namespaces.get(namespace) {
            return Ok(store.clone());
        }
        if let Some(resolver) = &self.resolver {
            return resolver(namespace);
        }
        Err(Error::NotFound)
    }
}

/// Filesystem dataset ports served under `/v1/files*`.
#[derive(Clone, Default)]
pub struct FilesServices {
    pub default: Option<Arc<dyn FilesPort>>,
    pub datasets: BTreeMap<u64, Arc<dyn FilesPort>>,
    pub resolver: Option<Arc<FilesDatasetResolver>>,
    pub admission: Option<Arc<FilesAdmissionHook>>,
}

type ResolvedFilesPort = (Arc<dyn FilesPort>, Option<Box<dyn Send + Sync>>);

impl FilesServices {
    pub fn single(port: Arc<dyn FilesPort>) -> Self {
        Self {
            default: Some(port),
            datasets: BTreeMap::new(),
            resolver: None,
            admission: None,
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default(mut self, port: Arc<dyn FilesPort>) -> Self {
        self.default = Some(port);
        self
    }

    pub fn with_dataset(mut self, dataset: DatasetId, port: Arc<dyn FilesPort>) -> Self {
        self.datasets.insert(dataset.0, port);
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<FilesDatasetResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn with_admission(mut self, admission: Arc<FilesAdmissionHook>) -> Self {
        self.admission = Some(admission);
        self
    }

    fn resolve(&self, dataset: Option<DatasetId>) -> Result<ResolvedFilesPort> {
        let lease = match (dataset, &self.admission) {
            (Some(ds), Some(admit)) => Some(admit(ds)?),
            _ => None,
        };
        if let Some(ds) = dataset {
            if let Some(port) = self.datasets.get(&ds.0) {
                return Ok((port.clone(), lease));
            }
            if let Some(resolver) = &self.resolver {
                return Ok((resolver(ds)?, lease));
            }
        }
        if let Some(default) = &self.default {
            return Ok((default.clone(), lease));
        }
        Err(Error::NotFound)
    }
}

/// Container catalog directory and optional upload-activity probe served under `/v1/catalog`.
#[derive(Clone)]
pub struct CatalogServices {
    pub directory: Arc<dyn Directory>,
    pub upload_activity: Option<Arc<dyn UploadActivity>>,
}

impl CatalogServices {
    pub fn new(directory: Arc<dyn Directory>) -> Self {
        Self {
            directory,
            upload_activity: None,
        }
    }

    pub fn with_upload_activity(mut self, activity: Arc<dyn UploadActivity>) -> Self {
        self.upload_activity = Some(activity);
        self
    }
}

/// Block owner service served under `/v1/block` and `/v1/block/read`.
#[derive(Clone)]
pub struct BlockServices {
    pub owner: Arc<dyn BlockOwner>,
    pub local_writer: Option<[u8; 16]>,
}

/// HTTP/1.1 JSON-over-mTLS request passed to a mounted `gamja-controller` API handler.
#[derive(Clone, Debug)]
pub struct ControllerHttpRequest {
    pub path: String,
    pub body: Vec<u8>,
    pub peer: Option<PeerPrincipal>,
    pub fingerprint: Option<[u8; 16]>,
}

/// HTTP/1.1 JSON-over-mTLS response returned by a mounted `gamja-controller` API handler.
#[derive(Clone, Debug)]
pub struct ControllerHttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub leader_hint: Option<String>,
}

impl ControllerHttpResponse {
    pub fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body,
            leader_hint: None,
        }
    }

    pub fn with_leader_hint(mut self, leader: Option<String>) -> Self {
        self.leader_hint = leader;
        self
    }
}

/// Async handler mounted on `gamja-controller:7443` for `/v1/ctrl/*` and `/v1/{owners,placements,authorize}`.
pub type ControllerHandler = dyn Fn(ControllerHttpRequest) -> Pin<Box<dyn Future<Output = ControllerHttpResponse> + Send>>
    + Send
    + Sync;

/// Maximum JSON request body accepted by `/v1/ctrl/*` controller API routes (256 KiB).
const MAX_CONTROLLER_JSON_BODY: usize = 256 * 1024;

/// Multiplexed service registry mounted on a single `:7000` (or `:7443`) mTLS listener.
#[derive(Clone, Default)]
pub struct MultiplexServices {
    pub objects: Option<ObjectServices>,
    pub state: Option<StateServices>,
    pub files: Option<FilesServices>,
    pub catalog: Option<CatalogServices>,
    pub block: Option<BlockServices>,
    pub block_admin: Option<BlockAdminPeer>,
    pub quorum: Option<Arc<dyn QuorumReplica>>,
    pub shards: Option<Arc<dyn ShardStore>>,
    pub agent_admin: Option<Arc<dyn AgentAdmin>>,
    pub metadata: Option<Arc<dyn NamespacePort + Send + Sync>>,
    pub blob: Option<Arc<dyn BlobPort + Send + Sync>>,
    pub control: Option<Arc<crate::control::Handler>>,
    pub controller_api: Option<Arc<ControllerHandler>>,
}

impl MultiplexServices {
    pub fn is_empty(&self) -> bool {
        self.objects.is_none()
            && self.state.is_none()
            && self.files.is_none()
            && self.catalog.is_none()
            && self.block.is_none()
            && self.block_admin.is_none()
            && self.quorum.is_none()
            && self.shards.is_none()
            && self.agent_admin.is_none()
            && self.metadata.is_none()
            && self.blob.is_none()
            && self.control.is_none()
            && self.controller_api.is_none()
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.objects = Some(objects);
        self
    }

    pub fn with_state(mut self, state: StateServices) -> Self {
        self.state = Some(state);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.files = Some(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.catalog = Some(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.block = Some(block);
        self
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.block_admin = Some(admin);
        self
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.quorum = Some(quorum);
        self
    }

    pub fn with_shards(mut self, shards: Arc<dyn ShardStore>) -> Self {
        self.shards = Some(shards);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.agent_admin = Some(agent_admin);
        self
    }

    pub fn with_metadata(mut self, metadata: Arc<dyn NamespacePort + Send + Sync>) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_blob(mut self, blob: Arc<dyn BlobPort + Send + Sync>) -> Self {
        self.blob = Some(blob);
        self
    }

    pub fn with_control(mut self, control: Arc<crate::control::Handler>) -> Self {
        self.control = Some(control);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.controller_api = Some(controller_api);
        self
    }

    fn wants_keep_alive(&self) -> bool {
        self.objects.is_some()
            || self.state.is_some()
            || self.files.is_some()
            || self.catalog.is_some()
            || self.block.is_some()
            || self.block_admin.is_some()
            || self.quorum.is_some()
            || self.shards.is_some()
            || self.agent_admin.is_some()
            || self.controller_api.is_some()
    }
}

pub(crate) struct ServerState {
    pub(crate) config: ServerConfig,
    authorization: Option<auth::Authorization>,
    workers: Arc<Semaphore>,
    pub(crate) services: MultiplexServices,
    catalog_leases: Arc<catalog::LeaseTable>,
    rpc_metrics: Arc<RpcMetrics>,
    keep_alive: bool,
    block_checkpoint: Option<Arc<Notify>>,
    attachment_recovery: Option<Arc<Notify>>,
    block_ready: Option<Arc<block::ReadyLane>>,
}

impl ServerState {
    pub(crate) fn block_admin(&self) -> Option<&BlockAdminPeer> {
        self.services
            .block_admin
            .as_ref()
            .or(self.config.block_admin.as_ref())
    }
}

pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, Infallible>;

type SharedTlsAcceptor = Arc<RwLock<tokio_rustls::TlsAcceptor>>;

pub struct ServerHandle {
    address: SocketAddr,
    tls: Option<SharedTlsAcceptor>,
    allow_unauthenticated_client: bool,
    rpc_metrics: Arc<RpcMetrics>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl ServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn rpc_metrics(&self) -> Arc<RpcMetrics> {
        self.rpc_metrics.clone()
    }

    /// Atomically replace the live server TLS certificate, private key, and client CA bundle
    /// without restarting the listener or interrupting in-flight streams.
    pub fn reload_tls(
        &self,
        certificate_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: &[u8],
    ) -> Result<()> {
        let Some(slot) = &self.tls else {
            return Err(Error::InvalidArgument(
                "cannot reload TLS on a plaintext listener",
            ));
        };
        let next = crate::tls::server_with_client_auth(
            certificate_pem,
            key_pem,
            client_ca_pem,
            self.allow_unauthenticated_client,
        )?;
        let mut guard = slot
            .write()
            .map_err(|_| Error::ResourceExhausted("TLS acceptor lock is poisoned".into()))?;
        *guard = next;
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }

    pub fn shutdown(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| {
                Error::Backend(Box::new(io::Error::other("RPC server thread failed")))
            })??;
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Start a loopback-only plaintext multiplexed RPC server (for local dev / `GAMJA_AGENT` loopback).
pub fn start_multiplex(config: ServerConfig, services: MultiplexServices) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback multiplexed RPC requires TLS",
        ));
    }
    start_multiplex_internal(config, services, None)
}

/// Start a single-port `:7000` mTLS multiplexed RPC server with live TLS reload support.
pub fn start_multiplex_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    start_multiplex_internal_opts(config, services, Some(tls), false)
}

/// Start a `:7443` `gamja-controller` mTLS listener supporting optional client certs strictly for
/// `POST /v1/ctrl/enroll` while enforcing verified SPIFFE mTLS on every other route.
pub fn start_controller_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server_with_client_auth(certificate_pem, key_pem, client_ca_pem, true)?;
    start_multiplex_internal_opts(config, services, Some(tls), true)
}

pub(crate) fn start_control(
    config: ServerConfig,
    tls: Option<tokio_rustls::TlsAcceptor>,
    handler: Arc<crate::control::Handler>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_control(handler),
        tls,
    )
}

pub fn start_metadata(
    config: ServerConfig,
    service: Arc<dyn NamespacePort + Send + Sync>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_metadata(service),
        None,
    )
}

pub fn start_blob(
    config: ServerConfig,
    service: Arc<dyn BlobPort + Send + Sync>,
) -> Result<ServerHandle> {
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_blob(service),
        None,
    )
}

pub fn start_objects(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback owner RPC requires TLS",
        ));
    }
    let epoch = wire::object_owner_epoch(epoch)?;
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
        None,
    )
}

pub fn start_objects_tls(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let epoch = wire::object_owner_epoch(epoch)?;
    start_multiplex_tls(
        config,
        MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
        certificate_pem,
        key_pem,
        client_ca_pem,
    )
}

pub fn start_block(
    config: ServerConfig,
    service: Arc<dyn BlockOwner>,
    writer: [u8; 16],
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() || writer == [0; 16] {
        return Err(Error::InvalidArgument(
            "plain block RPC needs a loopback and a configured writer",
        ));
    }
    start_multiplex_internal(
        config,
        MultiplexServices::default().with_block(BlockServices {
            owner: service,
            local_writer: Some(writer),
        }),
        None,
    )
}

pub fn start_block_tls(
    config: ServerConfig,
    service: Arc<dyn BlockOwner>,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    start_multiplex_tls(
        config,
        MultiplexServices::default().with_block(BlockServices {
            owner: service,
            local_writer: None,
        }),
        certificate_pem,
        key_pem,
        client_ca_pem,
    )
}

pub(crate) fn start_replication_server(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    shards: Option<Arc<dyn ShardStore>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    if quorum.is_none() && shards.is_none() {
        return Err(Error::InvalidArgument(
            "replication server requires at least a quorum or shard service",
        ));
    }
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback replication RPC requires TLS",
        ));
    }
    let mut services = MultiplexServices::default();
    if let Some(quorum) = quorum {
        services = services.with_quorum(quorum);
    }
    if let Some(shards) = shards {
        services = services.with_shards(shards);
    }
    start_multiplex_internal(config, services, tls)
}

fn start_multiplex_internal(
    config: ServerConfig,
    services: MultiplexServices,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    start_multiplex_internal_opts(config, services, tls, false)
}

fn start_multiplex_internal_opts(
    config: ServerConfig,
    services: MultiplexServices,
    tls: Option<tokio_rustls::TlsAcceptor>,
    allow_unauthenticated_client: bool,
) -> Result<ServerHandle> {
    if services.is_empty() {
        return Err(Error::InvalidArgument(
            "RPC server requires at least one registered service",
        ));
    }
    config.validate(&services, tls.is_some())?;
    let pairing = services
        .block
        .as_ref()
        .map_or(ReadySectorPairing::Disabled, |b| {
            b.owner.ready_sector_pairing()
        });
    let authorization = if config.requires_bearer() {
        Some(auth::Authorization::new(&config.token)?)
    } else {
        None
    };
    let listener = TcpListener::bind(config.bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(config.max_workers)
        .thread_keep_alive(Duration::from_secs(5))
        .thread_name("gamja-rpc")
        .enable_all()
        .build()?;
    let shutdown_timeout = config.request_timeout;
    let checkpoint_interval = services
        .block
        .as_ref()
        .and_then(|b| b.owner.background_checkpoint_interval());
    let block_checkpoint = services
        .block
        .as_ref()
        .is_some_and(|b| b.owner.has_background_checkpoint())
        .then(|| Arc::new(Notify::new()));
    let attachment_recovery = services
        .block_admin
        .as_ref()
        .or(config.block_admin.as_ref())
        .is_some_and(|admin| admin.owner.supports_attachment_capacity_recovery())
        .then(|| Arc::new(Notify::new()));
    let block_ready =
        (pairing != ReadySectorPairing::Disabled).then(|| Arc::new(block::ReadyLane::default()));
    let has_catalog = services.catalog.is_some();
    let keep_alive = services.wants_keep_alive();
    let rpc_metrics = RpcMetrics::new();
    let shared_tls: Option<SharedTlsAcceptor> = tls.map(|t| Arc::new(RwLock::new(t)));
    let handle_tls = shared_tls.clone();
    let handle_metrics = rpc_metrics.clone();
    let state = Arc::new(ServerState {
        workers: Arc::new(Semaphore::new(config.max_workers)),
        config,
        authorization,
        services,
        catalog_leases: Arc::new(catalog::LeaseTable::default()),
        rpc_metrics,
        keep_alive,
        block_checkpoint,
        attachment_recovery,
        block_ready,
    });
    let (stop, mut stopped) = oneshot::channel();
    let thread = thread::Builder::new()
        .name("gamja-rpc-owner".into())
        .spawn(move || {
            let result = runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let connections = Arc::new(Semaphore::new(state.config.max_connections));
                let mut tasks = tokio::task::JoinSet::new();
                let mut background = None;
                let mut checkpoint_timer = checkpoint_interval.map(|period| {
                    let mut timer = tokio::time::interval_at(
                        tokio::time::Instant::now() + period,
                        period,
                    );
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    timer
                });
                let mut lease_prune_timer = has_catalog.then(|| {
                    let period = Duration::from_secs(5);
                    let mut timer = tokio::time::interval_at(
                        tokio::time::Instant::now() + period,
                        period,
                    );
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    timer
                });
                let result = loop {
                    tokio::select! {
                        _ = &mut stopped => break Ok(()),
                        _ = async { state.block_checkpoint.as_ref().unwrap().notified().await },
                            if state.block_checkpoint.is_some() && background.is_none() => {
                                background = block::start_checkpoint(&state);
                            }
                        _ = async { checkpoint_timer.as_mut().unwrap().tick().await },
                            if checkpoint_timer.is_some() && background.is_none() => {
                                background = block::start_checkpoint(&state);
                            }
                        _ = async { state.attachment_recovery.as_ref().unwrap().notified().await },
                            if state.attachment_recovery.is_some() && background.is_none() => {
                                background = block::start_attachment_recovery(&state);
                            }
                        _ = async { lease_prune_timer.as_mut().unwrap().tick().await },
                            if lease_prune_timer.is_some() => {
                                state.catalog_leases.prune_expired();
                            }
                        done = async { background.as_mut().unwrap().await }, if background.is_some() => {
                            background = None;
                            if let Err(error) = block::background_result(done) {
                                break Err(error);
                            }
                        }
                        accepted = listener.accept() => {
                            while tasks.try_join_next().is_some() {}
                            let (stream, _) = match accepted {
                                Ok(stream) => stream,
                                Err(error) => break Err(error.into()),
                            };
                            let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                            if stream.set_nodelay(true).is_err() { continue; }
                            let state = state.clone();
                            let acceptor = shared_tls.as_ref().and_then(|slot| {
                                slot.read().ok().map(|guard| guard.clone())
                            });
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Some(tls) = acceptor {
                                    let timeout = state.config.request_timeout;
                                    let Ok(Ok(stream)) = tokio::time::timeout(timeout, tls.accept(stream)).await else {
                                        return;
                                    };
                                    let peer = match stream
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|chain| chain.first())
                                    {
                                        Some(cert) => match extract_peer_principal(cert.as_ref()) {
                                            Ok(principal) => Some(PeerConnection {
                                                fingerprint: principal.fingerprint,
                                                principal,
                                            }),
                                            Err(_) if !allow_unauthenticated_client => None,
                                            Err(_) => {
                                                // Missing, malformed, or ambiguous SPIFFE SAN -> drop fail closed.
                                                return;
                                            }
                                        },
                                        None => None,
                                    };
                                    serve_connection(stream, state, peer).await;
                                } else {
                                    serve_connection(stream, state, None).await;
                                }
                            });
                        },
                        Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    }
                };
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                if let Some(job) = background {
                    let completed = block::background_result(job.await);
                    result.and(completed)
                } else {
                    result
                }
            });
            runtime.shutdown_timeout(shutdown_timeout);
            result
        })?;
    Ok(ServerHandle {
        address,
        tls: handle_tls,
        allow_unauthenticated_client,
        rpc_metrics: handle_metrics,
        stop: Some(stop),
        thread: Some(thread),
    })
}

#[derive(Clone)]
pub(crate) struct PeerConnection {
    pub(crate) fingerprint: [u8; 16],
    pub(crate) principal: PeerPrincipal,
}

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
) {
    let timeout = state.config.request_timeout;
    let keep_alive = state.keep_alive;
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|mut request: Request<Incoming>| {
        *deadline.lock().unwrap() = tokio::time::Instant::now() + timeout;
        if let Some(peer) = peer.clone() {
            request.extensions_mut().insert(peer);
        }
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle(request, state).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(keep_alive)
        .max_headers(limits::HEADER_COUNT)
        .max_buf_size(limits::HEADER_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(timeout);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    loop {
        // Hyper may stop polling the body when a peer stops reading. Bound the
        // connection wait by the current request, with idle reads bounded as well.
        let expires = *deadline.lock().unwrap();
        if tokio::time::timeout_at(expires, &mut connection)
            .await
            .is_ok()
            || *deadline.lock().unwrap() <= expires
        {
            return;
        }
    }
}

async fn handle(request: Request<Incoming>, state: Arc<ServerState>) -> Response<ResponseBody> {
    let route = RpcRoute::from_path(request.uri().path());
    let guard = state.rpc_metrics.enter(route);
    let resp = dispatch_request(request, state).await;
    guard.finish_status(resp.status().as_u16());
    resp
}

async fn dispatch_request(
    request: Request<Incoming>,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    if let Some(auth) = &state.authorization
        && let Err(error) = auth.authorize(request.headers())
    {
        return reply_error(error);
    }
    if request.method() != Method::POST {
        return response(
            405,
            wire::error_response(&Error::InvalidArgument("RPC requires POST")),
        );
    }
    if request.uri().path().len() > 64 || request.uri().query().is_some() {
        return reply_error(Error::InvalidArgument("invalid RPC path"));
    }
    if request
        .headers()
        .contains_key(hyper::header::CONTENT_ENCODING)
    {
        return reply_error(Error::InvalidArgument(
            "RPC content encoding is unsupported",
        ));
    }

    let peer_conn = request.extensions().get::<PeerConnection>().cloned();
    let principal = peer_conn.as_ref().map(|p| &p.principal);

    if let Some(controller_api) = state.services.controller_api.clone()
        && is_controller_json_path(request.uri().path())
    {
        return dispatch_controller_json(request, state, controller_api, peer_conn).await;
    }

    if request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .is_none_or(|value| value.as_bytes() != b"application/x-gamja-rpc")
    {
        return reply_error(Error::InvalidArgument("invalid RPC content type"));
    }

    let authorized = match rbac::authorize_route(
        request.uri().path(),
        request.headers(),
        state.config.enforces_role_rbac(),
        principal,
        state.config.allow_console_admin,
    ) {
        Ok(scope) => scope,
        Err(error) => return reply_error(error),
    };

    match request.uri().path() {
        crate::control::PATH => {
            let Some(handler) = state.services.control.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            work::message_class(request.into_body(), &state, Class::Other, move |bytes| {
                crate::control::dispatch(bytes, handler.as_ref())
            })
            .await
        }
        "/v1/metadata" => {
            let Some(service) = state.services.metadata.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            work::message_class(request.into_body(), &state, Class::Other, move |bytes| {
                metadata::dispatch(service.as_ref(), bytes)
            })
            .await
        }
        "/v1/blob/prepare" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::prepare(request, service, state.clone()).await
        }
        "/v1/blob/read" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::read(request, service, state.clone()).await
        }
        "/v1/blob/apply" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::apply(request, service, state.clone()).await
        }
        "/v1/objects"
        | "/v1/objects/read"
        | "/v1/objects/write"
        | wire::OBJECT_ACTIVATION_PATH
        | wire::OBJECT_CLONE_PATH => {
            let Some(objects_cfg) = &state.services.objects else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            if let Some(expected_epoch) = objects_cfg.epoch
                && let Err(error) = objects::check_epoch(request.headers(), expected_epoch)
            {
                return reply_error(error);
            }
            let rbac::AuthorizedScope::Object { scope } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            if request.uri().path() == wire::OBJECT_ACTIVATION_PATH {
                return objects::activation(request.body(), state.config.object_activation_digest);
            }
            let service = match objects_cfg.resolve(&scope) {
                Ok(service) => service,
                Err(error) => return reply_error(error),
            };
            match request.uri().path() {
                "/v1/objects" => objects::call(request, service, state.clone()).await,
                "/v1/objects/read" => objects::read(request, service, state.clone()).await,
                "/v1/objects/write" => objects::write(request, service, state.clone()).await,
                wire::OBJECT_CLONE_PATH => objects::clone_op(request, service, state.clone()).await,
                _ => unreachable!(),
            }
        }
        wire::state::PATH => {
            let Some(state_cfg) = &state.services.state else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::State {
                namespace,
                read_only,
            } = authorized
            else {
                return reply_error(Error::Unauthorized);
            };
            let store = match state_cfg.resolve(&namespace) {
                Ok(store) => store,
                Err(error) => return reply_error(error),
            };
            state::handle(request, store, read_only, state.clone()).await
        }
        wire::files::PATH | wire::files::PATH_READ | wire::files::PATH_WRITE => {
            let Some(files_cfg) = &state.services.files else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::Files { dataset } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            let (port, lease) = match files_cfg.resolve(dataset) {
                Ok(resolved) => resolved,
                Err(error) => return reply_error(error),
            };
            match request.uri().path() {
                wire::files::PATH => files::call(request, port, lease, state.clone()).await,
                wire::files::PATH_READ => files::read(request, port, lease, state.clone()).await,
                wire::files::PATH_WRITE => files::write(request, port, lease, state.clone()).await,
                _ => unreachable!(),
            }
        }
        wire::catalog::PATH => {
            let Some(cat_cfg) = &state.services.catalog else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::Catalog { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            catalog::handle(
                request,
                cat_cfg.directory.clone(),
                cat_cfg.upload_activity.clone(),
                state.catalog_leases.clone(),
                role,
                state.clone(),
            )
            .await
        }
        "/v1/block" => {
            let Some(block_cfg) = &state.services.block else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            block::call(
                request,
                block_cfg.owner.clone(),
                block_cfg.local_writer,
                &state,
            )
            .await
        }
        "/v1/block/read" => {
            let Some(block_cfg) = &state.services.block else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            block::read(
                request,
                block_cfg.owner.clone(),
                block_cfg.local_writer,
                &state,
            )
            .await
        }
        "/v1/block/admin" => {
            if state.block_admin().is_none() {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            }
            let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            block::admin(request, role, &state).await
        }
        path if path.starts_with("/v1/repl/") => {
            if state.services.quorum.is_none() && state.services.shards.is_none() {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            }
            if state.services.controller_api.is_some()
                && state.config.enforces_role_rbac()
                && principal.is_none_or(|p| p.role != crate::pki::PeerRole::Controller)
            {
                return reply_error(Error::Unauthorized);
            }
            crate::replication::server::handle(
                request,
                state.services.quorum.clone(),
                state.services.shards.clone(),
                state.clone(),
            )
            .await
        }
        wire::agent::PATH_STATUS | wire::agent::PATH_TELEMETRY => {
            let Some(agent) = state.services.agent_admin.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            agent::read_only(request, agent, state.clone()).await
        }
        wire::agent::PATH_ADMIN => {
            let Some(agent) = state.services.agent_admin.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            agent::admin(request, agent, state.clone()).await
        }
        _ => reply_error(Error::InvalidArgument("unknown RPC service path")),
    }
}

fn is_controller_json_path(path: &str) -> bool {
    path.starts_with("/v1/ctrl/")
        || matches!(path, "/v1/owners" | "/v1/placements" | "/v1/authorize")
}

fn json_error_response(status: u16, message: &str) -> Response<ResponseBody> {
    let body = serde_json::json!({ "error": message }).to_string();
    let mut response = Response::new(Full::new(Bytes::from(body)).boxed_unsync());
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

async fn dispatch_controller_json(
    request: Request<Incoming>,
    state: Arc<ServerState>,
    handler: Arc<ControllerHandler>,
    peer_conn: Option<PeerConnection>,
) -> Response<ResponseBody> {
    let path = request.uri().path().to_owned();
    let content_type_ok = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        });
    if !content_type_ok {
        return json_error_response(400, "controller API requires application/json content type");
    }

    let peer = peer_conn.as_ref().map(|p| p.principal.clone());
    let fingerprint = peer_conn.as_ref().map(|p| p.fingerprint);

    // Enforce mTLS principal BEFORE reading any request body except first-boot `/v1/ctrl/enroll`.
    if state.config.enforces_role_rbac() && path != "/v1/ctrl/enroll" {
        let Some(ref principal) = peer else {
            return json_error_response(401, "mTLS SPIFFE peer certificate required");
        };
        if path.starts_with("/v1/ctrl/consensus/")
            && principal.role != crate::pki::PeerRole::Controller
        {
            return json_error_response(403, "controller consensus requires PeerRole::Controller");
        }
    }

    let body = match limits::body(
        request.into_body(),
        MAX_CONTROLLER_JSON_BODY,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            let status = match error {
                Error::ResourceExhausted(_) => 413,
                Error::OutcomeUnknown(_) => 408,
                _ => 400,
            };
            return json_error_response(status, &error.to_string());
        }
    };

    let reply = handler(ControllerHttpRequest {
        path,
        body,
        peer,
        fingerprint,
    })
    .await;

    let mut resp = Response::new(Full::new(Bytes::from(reply.body)).boxed_unsync());
    *resp.status_mut() = hyper::StatusCode::from_u16(reply.status)
        .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(reply.content_type),
    );
    if let Some(leader) = reply.leader_hint
        && let Ok(val) = hyper::header::HeaderValue::from_str(&leader)
    {
        resp.headers_mut().insert("x-gamja-leader", val);
    }
    resp
}

fn response(status: u16, bytes: impl Into<Bytes>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(bytes.into()).boxed_unsync());
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
    );
    response
}

pub(crate) fn reply_error(error: Error) -> Response<ResponseBody> {
    let status = match &error {
        Error::Unauthorized => 401,
        Error::InvalidArgument(_) => 400,
        Error::NotFound => 404,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) => 503,
        Error::Corruption(_) | Error::Io(_) | Error::Backend(_) => 500,
    };
    response(status, wire::error_response(&error))
}
