use super::{
    BlockAdminPeer, ControllerHandler, ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    TableServices,
};
use contracts::{
    BlobPort, NamespacePort, ObjectService, StateStore,
    agent::AgentAdmin,
    block::BlockOwner,
    containers::{Directory, UploadActivity},
    files::FilesPort,
    replication::{QuorumReplica, ShardStore},
};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, num::NonZeroU64, sync::Arc};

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

    pub(super) fn resolve(&self, scope: &str) -> Result<Arc<dyn ObjectService>> {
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

    pub(super) fn resolve(&self, namespace: &str) -> Result<Arc<dyn StateStore>> {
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

    pub(super) fn resolve(&self, dataset: Option<DatasetId>) -> Result<ResolvedFilesPort> {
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

/// Foreground data, catalog, metadata, blob, and table services mounted on `:7000`.
#[derive(Clone, Default)]
pub struct DataPlaneServices {
    pub objects: Option<ObjectServices>,
    pub state: Option<StateServices>,
    pub files: Option<FilesServices>,
    pub catalog: Option<CatalogServices>,
    pub block: Option<BlockServices>,
    pub metadata: Option<Arc<dyn NamespacePort + Send + Sync>>,
    pub blob: Option<Arc<dyn BlobPort + Send + Sync>>,
    pub table: Option<TableServices>,
}

impl DataPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.objects.is_none()
            && self.state.is_none()
            && self.files.is_none()
            && self.catalog.is_none()
            && self.block.is_none()
            && self.metadata.is_none()
            && self.blob.is_none()
            && self.table.is_none()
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

    pub fn with_metadata(mut self, metadata: Arc<dyn NamespacePort + Send + Sync>) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_blob(mut self, blob: Arc<dyn BlobPort + Send + Sync>) -> Self {
        self.blob = Some(blob);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.table = Some(table);
        self
    }

    pub(super) fn wants_keep_alive(&self) -> bool {
        self.objects.is_some()
            || self.state.is_some()
            || self.files.is_some()
            || self.catalog.is_some()
            || self.block.is_some()
            || self.table.is_some()
    }
}

/// Tier 1 quorum consensus and Tier 2 erasure shard replication services mounted on `:7000`.
#[derive(Clone, Default)]
pub struct ReplicationPlaneServices {
    pub quorum: Option<Arc<dyn QuorumReplica>>,
    pub shards: Option<Arc<dyn ShardStore>>,
}

impl ReplicationPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.quorum.is_none() && self.shards.is_none()
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.quorum = Some(quorum);
        self
    }

    pub fn with_shards(mut self, shards: Arc<dyn ShardStore>) -> Self {
        self.shards = Some(shards);
        self
    }

    pub(super) fn wants_keep_alive(&self) -> bool {
        !self.is_empty()
    }
}

/// Administrative and control-plane RPC services mounted on `:7000` / `:7443`.
#[derive(Clone, Default)]
pub struct ControlPlaneServices {
    pub block_admin: Option<BlockAdminPeer>,
    pub agent_admin: Option<Arc<dyn AgentAdmin>>,
    pub control: Option<Arc<crate::control::Handler>>,
    pub controller_api: Option<Arc<ControllerHandler>>,
}

impl ControlPlaneServices {
    pub fn is_empty(&self) -> bool {
        self.block_admin.is_none()
            && self.agent_admin.is_none()
            && self.control.is_none()
            && self.controller_api.is_none()
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.block_admin = Some(admin);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.agent_admin = Some(agent_admin);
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

    pub(super) fn wants_keep_alive(&self) -> bool {
        self.block_admin.is_some() || self.agent_admin.is_some() || self.controller_api.is_some()
    }
}

/// Multiplexed service registry mounted on a single `:7000` (or `:7443`) mTLS listener,
/// organized into cohesive data, replication, control, and dynamic extension planes.
#[derive(Clone, Default)]
pub struct MultiplexServices {
    pub data: DataPlaneServices,
    pub replication: ReplicationPlaneServices,
    pub control: ControlPlaneServices,
    pub extensions: MultiplexRouter,
}

impl MultiplexServices {
    pub fn builder() -> MultiplexServicesBuilder {
        MultiplexServicesBuilder::default()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
            && self.replication.is_empty()
            && self.control.is_empty()
            && self.extensions.is_empty()
    }

    pub fn with_data_plane(mut self, data: DataPlaneServices) -> Self {
        self.data = data;
        self
    }

    pub fn with_replication_plane(mut self, replication: ReplicationPlaneServices) -> Self {
        self.replication = replication;
        self
    }

    pub fn with_control_plane(mut self, control: ControlPlaneServices) -> Self {
        self.control = control;
        self
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.data.objects = Some(objects);
        self
    }

    pub fn with_state(mut self, state: StateServices) -> Self {
        self.data.state = Some(state);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.data.files = Some(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.data.catalog = Some(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.data.block = Some(block);
        self
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.control.block_admin = Some(admin);
        self
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.replication.quorum = Some(quorum);
        self
    }

    pub fn with_shards(mut self, shards: Arc<dyn ShardStore>) -> Self {
        self.replication.shards = Some(shards);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.control.agent_admin = Some(agent_admin);
        self
    }

    pub fn with_metadata(mut self, metadata: Arc<dyn NamespacePort + Send + Sync>) -> Self {
        self.data.metadata = Some(metadata);
        self
    }

    pub fn with_blob(mut self, blob: Arc<dyn BlobPort + Send + Sync>) -> Self {
        self.data.blob = Some(blob);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.data.table = Some(table);
        self
    }

    pub fn with_control(mut self, control: Arc<crate::control::Handler>) -> Self {
        self.control.control = Some(control);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.control.controller_api = Some(controller_api);
        self
    }

    /// Merge a pre-built [`MultiplexRouter`] into this listener's dynamic extension registry.
    pub fn with_router(mut self, router: MultiplexRouter) -> Result<Self> {
        self.extensions.merge(router)?;
        Ok(self)
    }

    /// Register a single custom [`ExtensionRoute`] onto this `:7000` listener.
    pub fn with_route(mut self, route: ExtensionRoute) -> Result<Self> {
        self.extensions.register(route)?;
        Ok(self)
    }

    /// Register an [`RpcServiceExtension`] plugin onto this `:7000` listener.
    pub fn with_extension<E: RpcServiceExtension + ?Sized>(
        mut self,
        extension: &E,
    ) -> Result<Self> {
        self.extensions.register_extension(extension)?;
        Ok(self)
    }

    pub(super) fn wants_keep_alive(&self) -> bool {
        self.data.wants_keep_alive()
            || self.replication.wants_keep_alive()
            || self.control.wants_keep_alive()
            || !self.extensions.is_empty()
    }
}

/// Fluent builder for assembling [`MultiplexServices`] by domain plane or individual service.
#[derive(Clone, Default)]
pub struct MultiplexServicesBuilder {
    services: MultiplexServices,
}

impl MultiplexServicesBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data_plane(mut self, data: DataPlaneServices) -> Self {
        self.services.data = data;
        self
    }

    pub fn replication_plane(mut self, replication: ReplicationPlaneServices) -> Self {
        self.services.replication = replication;
        self
    }

    pub fn control_plane(mut self, control: ControlPlaneServices) -> Self {
        self.services.control = control;
        self
    }

    pub fn with_objects(mut self, objects: ObjectServices) -> Self {
        self.services = self.services.with_objects(objects);
        self
    }

    pub fn with_state(mut self, state: StateServices) -> Self {
        self.services = self.services.with_state(state);
        self
    }

    pub fn with_files(mut self, files: FilesServices) -> Self {
        self.services = self.services.with_files(files);
        self
    }

    pub fn with_catalog(mut self, catalog: CatalogServices) -> Self {
        self.services = self.services.with_catalog(catalog);
        self
    }

    pub fn with_block(mut self, block: BlockServices) -> Self {
        self.services = self.services.with_block(block);
        self
    }

    pub fn with_block_admin(mut self, admin: BlockAdminPeer) -> Self {
        self.services = self.services.with_block_admin(admin);
        self
    }

    pub fn with_quorum(mut self, quorum: Arc<dyn QuorumReplica>) -> Self {
        self.services = self.services.with_quorum(quorum);
        self
    }

    pub fn with_shards(mut self, shards: Arc<dyn ShardStore>) -> Self {
        self.services = self.services.with_shards(shards);
        self
    }

    pub fn with_agent_admin(mut self, agent_admin: Arc<dyn AgentAdmin>) -> Self {
        self.services = self.services.with_agent_admin(agent_admin);
        self
    }

    pub fn with_metadata(mut self, metadata: Arc<dyn NamespacePort + Send + Sync>) -> Self {
        self.services = self.services.with_metadata(metadata);
        self
    }

    pub fn with_blob(mut self, blob: Arc<dyn BlobPort + Send + Sync>) -> Self {
        self.services = self.services.with_blob(blob);
        self
    }

    pub fn with_table(mut self, table: TableServices) -> Self {
        self.services = self.services.with_table(table);
        self
    }

    pub fn with_control(mut self, control: Arc<crate::control::Handler>) -> Self {
        self.services = self.services.with_control(control);
        self
    }

    pub fn with_controller_api(mut self, controller_api: Arc<ControllerHandler>) -> Self {
        self.services = self.services.with_controller_api(controller_api);
        self
    }

    /// Merge a pre-built [`MultiplexRouter`] into the builder's extension registry.
    pub fn with_router(mut self, router: MultiplexRouter) -> Result<Self> {
        self.services = self.services.with_router(router)?;
        Ok(self)
    }

    /// Register a single custom [`ExtensionRoute`] into the builder's extension registry.
    pub fn with_route(mut self, route: ExtensionRoute) -> Result<Self> {
        self.services = self.services.with_route(route)?;
        Ok(self)
    }

    /// Register an [`RpcServiceExtension`] plugin into the builder's extension registry.
    pub fn with_extension<E: RpcServiceExtension + ?Sized>(
        mut self,
        extension: &E,
    ) -> Result<Self> {
        self.services = self.services.with_extension(extension)?;
        Ok(self)
    }

    pub fn build(self) -> MultiplexServices {
        self.services
    }
}

impl From<MultiplexServicesBuilder> for MultiplexServices {
    fn from(builder: MultiplexServicesBuilder) -> Self {
        builder.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::ControllerHttpResponse;

    #[test]
    fn multiplex_services_domain_planes_and_builder_invariants() {
        let empty = MultiplexServices::builder().build();
        assert!(empty.is_empty());
        assert!(empty.data.is_empty());
        assert!(empty.replication.is_empty());
        assert!(empty.control.is_empty());
        assert!(!empty.wants_keep_alive());

        let data = DataPlaneServices::default()
            .with_objects(ObjectServices::scoped())
            .with_state(StateServices::new())
            .with_files(FilesServices::new());
        assert!(!data.is_empty());
        assert!(data.wants_keep_alive());

        let ctrl_handler: Arc<ControllerHandler> =
            Arc::new(|_| Box::pin(async { ControllerHttpResponse::json(200, b"{}".to_vec()) }));
        let control = ControlPlaneServices::default().with_controller_api(ctrl_handler);
        assert!(!control.is_empty());
        assert!(control.wants_keep_alive());

        let built = MultiplexServices::builder()
            .data_plane(data)
            .control_plane(control)
            .build();
        assert!(!built.is_empty());
        assert!(built.replication.is_empty());
        assert!(built.data.objects.is_some());
        assert!(built.data.state.is_some());
        assert!(built.data.files.is_some());
        assert!(built.control.controller_api.is_some());
        assert!(built.wants_keep_alive());

        let control_only = MultiplexServices::builder()
            .with_control(Arc::new(|_| Ok(())))
            .build();
        assert!(!control_only.is_empty());
        assert!(!control_only.wants_keep_alive());
    }
}
