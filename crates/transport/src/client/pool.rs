//! Thread-safe hot-swappable `:7000` agent client pool.
//!
//! Supports both:
//! - Direct single-node bypass (`GAMJA_AGENT=<host:port>`), and
//! - Dynamic topology/TLS updates pushed by the Slice 5B `gamja-controller` discovery watcher
//!   and background certificate renewal loop without restarting gateways or `gamja-console`.
//!
//! Also provides [`PooledObjectClient`], [`PooledStateClient`], [`PooledFilesClient`],
//! [`PooledCatalogClient`], and [`PooledAgentClient`] wrappers that cache active HTTP/1.1
//! keep-alive clients per pool generation and transparently rebuild on endpoint failover or
//! live mTLS certificate renewal.

use super::{
    AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, StateClient,
    catalog::RemoteCatalogLease,
};
use crate::server::rbac;
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService, StateMutation, StatePage, StateStore,
    StateValue,
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    containers::{Container, Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FilesError, FilesExportInfo, FilesPort, FilesResult, PropertyChange, TreeEditRequest,
        WriteGroupError, WriteOp,
    },
    replication::{ReconcileReport, ReplicaId, ReplicationStatus},
    state::RecordVisit,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    num::NonZeroU64,
    sync::{Arc, Condvar, Mutex, RwLock, atomic::AtomicBool},
    time::{Duration, Instant},
};

/// Discovered or statically pinned `gamja-agent:7000` endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentEndpoint {
    pub node_id: String,
    pub replica_id: Option<ReplicaId>,
    pub address: SocketAddr,
    pub is_primary: bool,
    pub ready: bool,
}

impl AgentEndpoint {
    pub fn direct(address: SocketAddr) -> Self {
        Self {
            node_id: "direct".to_owned(),
            replica_id: None,
            address,
            is_primary: true,
            ready: true,
        }
    }
}

/// Shared transport parameters applied to every client constructed by [`AgentPool`].
#[derive(Clone)]
pub struct AgentPoolConfig {
    pub token: String,
    pub timeout: Duration,
    pub max_stream_bytes: u64,
    pub tls: Option<ureq::tls::TlsConfig>,
}

impl AgentPoolConfig {
    pub fn loopback(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            tls: None,
        }
    }

    pub fn mtls(
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Ok(Self {
            token: String::new(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            tls: Some(tls),
        })
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    fn client_config(&self, address: SocketAddr) -> ClientConfig {
        ClientConfig {
            address,
            token: self.token.clone(),
            timeout: self.timeout,
            max_stream_bytes: self.max_stream_bytes,
        }
    }
}

struct PoolState {
    revision: u64,
    generation: u64,
    endpoints: Vec<AgentEndpoint>,
    config: AgentPoolConfig,
}

struct PoolInner {
    state: RwLock<PoolState>,
    changed_lock: Mutex<u64>,
    changed: Condvar,
}

/// Thread-safe, hot-swappable client factory for one or more `gamja-agent:7000` endpoints.
#[derive(Clone)]
pub struct AgentPool {
    inner: Arc<PoolInner>,
}

impl AgentPool {
    /// Pin the pool to a single `GAMJA_AGENT` endpoint (no controller discovery required).
    pub fn direct(endpoint: AgentEndpoint, config: AgentPoolConfig) -> Result<Self> {
        Self::new(vec![endpoint], config)
    }

    /// Initialize the pool from a seed list of agent endpoints.
    pub fn new(endpoints: Vec<AgentEndpoint>, config: AgentPoolConfig) -> Result<Self> {
        validate_endpoints(&endpoints, config.tls.is_some())?;
        Ok(Self {
            inner: Arc::new(PoolInner {
                state: RwLock::new(PoolState {
                    revision: 0,
                    generation: 1,
                    endpoints,
                    config,
                }),
                changed_lock: Mutex::new(1),
                changed: Condvar::new(),
            }),
        })
    }

    fn notify_generation(&self, generation: u64) {
        if let Ok(mut guard) = self.inner.changed_lock.lock() {
            *guard = generation;
            self.inner.changed.notify_all();
        }
    }

    /// Atomically replace the discovered agent set when `revision` advances.
    pub fn replace_endpoints(&self, revision: u64, endpoints: Vec<AgentEndpoint>) -> Result<()> {
        let next_gen = {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
            validate_endpoints(&endpoints, guard.config.tls.is_some())?;
            if revision < guard.revision {
                return Ok(());
            }
            let changed = guard.endpoints != endpoints;
            guard.revision = revision;
            guard.endpoints = endpoints;
            if changed {
                guard.generation = guard.generation.saturating_add(1);
                Some(guard.generation)
            } else {
                None
            }
        };
        if let Some(generation) = next_gen {
            self.notify_generation(generation);
        }
        Ok(())
    }

    /// Atomically swap client mTLS credentials after a certificate renewal without restart.
    pub fn reload_tls(
        &self,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<()> {
        let next_tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        let next_gen = {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
            guard.config.tls = Some(next_tls);
            guard.generation = guard.generation.saturating_add(1);
            guard.generation
        };
        self.notify_generation(next_gen);
        Ok(())
    }

    pub fn revision(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .revision
    }

    /// Monotonic generation bumped on every endpoint set change or live mTLS reload.
    pub fn generation(&self) -> u64 {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    pub fn endpoints(&self) -> Vec<AgentEndpoint> {
        self.inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .clone()
    }

    /// Wait up to `timeout` for at least one agent endpoint to become available.
    pub fn wait_ready(&self, timeout: Duration) -> Result<AgentEndpoint> {
        if let Ok(ep) = self.primary_endpoint() {
            return Ok(ep);
        }
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .changed_lock
            .lock()
            .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
        loop {
            if let Ok(ep) = self.primary_endpoint() {
                return Ok(ep);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "timed out waiting for a ready gamja-agent endpoint".into(),
                ));
            }
            let (next, _) = self
                .inner
                .changed
                .wait_timeout(guard, remaining.min(Duration::from_millis(200)))
                .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
            guard = next;
        }
    }

    /// Select the preferred ready Primary endpoint (falling back to any ready endpoint).
    pub fn primary_endpoint(&self) -> Result<AgentEndpoint> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        select_primary(&guard.endpoints).cloned()
    }

    pub fn object_client(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        let (addr, cfg) = self.primary_target()?;
        ObjectClient::with_tls_config(cfg.client_config(addr), epoch, scope, cfg.tls)
    }

    pub fn state_client(&self, namespace: &str) -> Result<StateClient> {
        let (addr, cfg) = self.primary_target()?;
        StateClient::with_tls_config(cfg.client_config(addr), namespace, cfg.tls)
    }

    pub fn files_client(&self, dataset: Option<DatasetId>) -> Result<FilesClient> {
        let (addr, cfg) = self.primary_target()?;
        FilesClient::with_tls_config(cfg.client_config(addr), dataset, cfg.tls)
    }

    pub fn catalog_client(&self) -> Result<CatalogClient> {
        let (addr, cfg) = self.primary_target()?;
        CatalogClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client(&self) -> Result<AgentClient> {
        let (addr, cfg) = self.primary_target()?;
        AgentClient::with_tls_config(cfg.client_config(addr), cfg.tls)
    }

    pub fn agent_client_for(&self, node_id: &str) -> Result<AgentClient> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = guard
            .endpoints
            .iter()
            .find(|ep| ep.node_id == node_id)
            .ok_or(Error::NotFound)?;
        let cfg = guard.config.clone();
        AgentClient::with_tls_config(cfg.client_config(ep.address), cfg.tls)
    }

    /// Build a live hot-swapping [`PooledObjectClient`] bound to this pool.
    pub fn pooled_objects(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<PooledObjectClient> {
        if let Some(s) = scope {
            rbac::validate_object_scope(s)?;
        }
        Ok(PooledObjectClient {
            pool: self.clone(),
            epoch,
            scope: scope.map(str::to_owned),
            cached: Arc::new(RwLock::new(None)),
        })
    }

    /// Build a live hot-swapping [`PooledStateClient`] bound to `namespace`.
    pub fn pooled_state(&self, namespace: &str) -> Result<PooledStateClient> {
        rbac::validate_state_namespace(namespace)?;
        Ok(PooledStateClient {
            pool: self.clone(),
            namespace: namespace.to_owned(),
            cached: Arc::new(RwLock::new(None)),
        })
    }

    /// Build a live hot-swapping [`PooledFilesClient`] scoped to `dataset`.
    pub fn pooled_files(&self, dataset: Option<DatasetId>) -> PooledFilesClient {
        PooledFilesClient {
            pool: self.clone(),
            dataset,
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Build a live hot-swapping [`PooledCatalogClient`] bound to this pool.
    pub fn pooled_catalog(&self) -> PooledCatalogClient {
        PooledCatalogClient {
            pool: self.clone(),
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Build a live hot-swapping [`PooledAgentClient`] bound to this pool.
    pub fn pooled_agent(&self) -> PooledAgentClient {
        PooledAgentClient {
            pool: self.clone(),
            cached: Arc::new(RwLock::new(None)),
        }
    }

    fn primary_target(&self) -> Result<(SocketAddr, AgentPoolConfig)> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| Error::ResourceExhausted("agent pool lock poisoned".into()))?;
        let ep = select_primary(&guard.endpoints)?;
        Ok((ep.address, guard.config.clone()))
    }
}

fn select_primary(endpoints: &[AgentEndpoint]) -> Result<&AgentEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.is_primary && ep.ready)
        .or_else(|| endpoints.iter().find(|ep| ep.ready))
        .or_else(|| endpoints.first())
        .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))
}

fn validate_endpoints(endpoints: &[AgentEndpoint], has_tls: bool) -> Result<()> {
    for ep in endpoints {
        if ep.node_id.is_empty() || ep.address.port() == 0 {
            return Err(Error::InvalidArgument("invalid agent pool endpoint"));
        }
        if !has_tls && !ep.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback agent pool endpoint requires mTLS",
            ));
        }
    }
    Ok(())
}

type CachedClient<C> = Arc<RwLock<Option<(u64, Arc<C>)>>>;

fn resolve_cached<C>(
    pool: &AgentPool,
    cache: &CachedClient<C>,
    build: impl FnOnce() -> Result<C>,
) -> Result<Arc<C>> {
    let generation = pool.generation();
    if let Ok(guard) = cache.read()
        && let Some((cached_gen, client)) = guard.as_ref()
        && *cached_gen == generation
    {
        return Ok(client.clone());
    }
    let client = Arc::new(build()?);
    if let Ok(mut guard) = cache.write() {
        *guard = Some((generation, client.clone()));
    }
    Ok(client)
}

// ---------------------------------------------------------------------------
// Hot-Swapping Pooled Client Wrappers
// ---------------------------------------------------------------------------

/// Live hot-swapping [`ObjectService`] + [`ObjectPublication`] + [`ObjectCloning`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledObjectClient {
    pool: AgentPool,
    epoch: Option<NonZeroU64>,
    scope: Option<String>,
    cached: CachedClient<ObjectClient>,
}

impl PooledObjectClient {
    fn current(&self) -> Result<Arc<ObjectClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.object_client(self.epoch, self.scope.as_deref())
        })
    }
}

impl ObjectService for PooledObjectClient {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        let client = self.current().ok()?;
        client.cloning().map(|_| self as &dyn ObjectCloning)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.current()?.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.current()?
            .put_object(dataset, key, input, condition, metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.current()?
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.current()?.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.current()?.delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.current()?.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.current()?.rename_object(dataset, source, destination)
    }
}

impl ObjectCloning for PooledObjectClient {
    fn domain_id(&self) -> [u8; 16] {
        self.current()
            .ok()
            .map_or([0; 16], |client| client.domain_id())
    }

    fn max_bytes(&self) -> u64 {
        self.current().ok().map_or(0, |client| client.max_bytes())
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.current()?
            .clone_object(domain, source, target, condition, application_metadata)
    }
}

impl ObjectPublication for PooledObjectClient {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.current()?.lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.current()?.put_object_once(request, input)
    }
}

/// Live hot-swapping [`StateStore`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledStateClient {
    pool: AgentPool,
    namespace: String,
    cached: CachedClient<StateClient>,
}

impl PooledStateClient {
    fn current(&self) -> Result<Arc<StateClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.state_client(&self.namespace)
        })
    }

    pub fn read_inline_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
        self.current()?.read_inline_batch(keys)
    }
}

impl StateStore for PooledStateClient {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        self.current()?.load(key)
    }

    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        self.current()?.read_inline(visit)
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.current()?.save(key, bytes)
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.current()?.remove(key)
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        self.current()?.list(prefix, after, limit)
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        self.current()?.apply(changes)
    }
}

/// Live hot-swapping [`FilesPort`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledFilesClient {
    pool: AgentPool,
    dataset: Option<DatasetId>,
    cached: CachedClient<FilesClient>,
}

impl PooledFilesClient {
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        self.pool.pooled_files(Some(dataset))
    }

    fn current(&self) -> FilesResult<Arc<FilesClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.files_client(self.dataset)
        })
        .map_err(FilesError::from)
    }
}

impl FilesPort for PooledFilesClient {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        self.current()?.export_info()
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.current()?.getattr(inode)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.current()?.lookup(directory, name)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.current()?.parent(inode)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.current()?.readdir(directory, after_cookie, limit)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.current()?.readdir_names(directory, after_name, limit)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.current()?
            .create(directory, name, kind, attributes, exclusive_verifier)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.current()?.remove(directory, name)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.current()?.remove_checked(directory, name, condition)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.current()?
            .rename(source_directory, source, target_directory, target)
    }

    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        self.current()?.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.current()?.setattr(inode, attributes)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.current()?.commit(inode, offset, count)
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.current()?.readlink(inode)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.current()?.link(inode, directory, name)
    }

    fn open(&self, inode: u64) -> FilesResult<()> {
        self.current()?.open(inode)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.current()?.close(inode)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        self.current()?.read(inode, offset, output)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.current()?
            .read_version(inode, generation, change, offset, output)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        self.current()?
            .read_stream(inode, version, offset, length, output)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.current()?.write(inode, offset, input)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.current()?
            .write_checked(inode, generation, change, offset, input)
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        self.current()?.replace_file(
            parent,
            name,
            condition,
            application_metadata,
            properties,
            input,
        )
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let client = self
            .current()
            .map_err(|error| WriteGroupError::Failed { error })?;
        client.write_group(ops)
    }

    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.current()?.properties_get(inode)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        self.current()?
            .properties_patch(parent, name, condition, changes)
    }

    fn tree_epoch(&self) -> FilesResult<u64> {
        self.current()?.tree_epoch()
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        self.current()?.tree_edit(request, cancel)
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        self.current()?
            .metadata_for_version(inode, generation, change)
    }
}

/// Live hot-swapping [`Directory`] + [`UploadActivity`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledCatalogClient {
    pool: AgentPool,
    cached: CachedClient<CatalogClient>,
}

impl PooledCatalogClient {
    fn current(&self) -> Result<Arc<CatalogClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.catalog_client())
    }

    pub fn resolve(&self, kind: ContainerKind, name: &str) -> Result<DatasetId> {
        self.current()?.resolve(kind, name)
    }

    pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease> {
        self.current()?.enter_with_ttl(dataset, ttl_ms)
    }
}

impl Directory for PooledCatalogClient {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        self.current()?.containers(kind)
    }

    fn create(&self, request: Create) -> Result<Container> {
        self.current()?.create(request)
    }

    fn delete(&self, kind: ContainerKind, name: &str, revision: u64) -> Result<()> {
        self.current()?.delete(kind, name, revision)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        self.current()?.enter(dataset)
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.current()?.bucket(name)
    }
}

impl UploadActivity for PooledCatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        self.current()?.has_pending(dataset)
    }
}

/// Live hot-swapping [`AgentAdmin`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledAgentClient {
    pool: AgentPool,
    cached: CachedClient<AgentClient>,
}

impl PooledAgentClient {
    fn current(&self) -> Result<Arc<AgentClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.agent_client())
    }
}

impl AgentAdmin for PooledAgentClient {
    fn status(&self) -> Result<AgentStatus> {
        self.current()?.status()
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.current()?.telemetry()
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.current()?.replication_status()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.current()?.trigger_online_gc(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.current()?.trigger_reconcile()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        self.current()?.set_node_state(request)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.current()?.planned_step_down(request)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.current()?.promote_term(request)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.current()?.seal_segment(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.current()?.analyze_capacity()
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.current()?.device_op(request)
    }
}
