//! Hot-swapping pooled wrappers for Objects, State, Files, Catalog, and AgentAdmin.

use super::{
    AgentClient, AgentPool, CatalogClient, FilesClient, ObjectClient, StateClient,
    catalog::{RemoteCatalogLease, SharedDatasetLease},
    pool::{CachedClient, resolve_cached},
};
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
        FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort, FilesResult,
        FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
    replication::{ReconcileReport, ReplicationStatus},
    state::RecordVisit,
};
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result};
use std::{
    io::{Read, Write},
    num::NonZeroU64,
    sync::{Arc, atomic::AtomicBool},
};

/// Live hot-swapping [`ObjectService`] + [`ObjectPublication`] + [`ObjectCloning`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledObjectClient {
    pub(super) pool: AgentPool,
    pub(super) epoch: Option<NonZeroU64>,
    pub(super) scope: Option<String>,
    pub(super) cached: CachedClient<ObjectClient>,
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
    pub(super) pool: AgentPool,
    pub(super) namespace: String,
    pub(super) cached: CachedClient<StateClient>,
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
    pub(super) pool: AgentPool,
    pub(super) dataset: Option<DatasetId>,
    pub(super) cached: CachedClient<FilesClient>,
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

impl FilesMetaPort for PooledFilesClient {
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
}

impl FilesIoPort for PooledFilesClient {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.current()?.commit(inode, offset, count)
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
}

impl FilesPropertyPort for PooledFilesClient {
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

impl FilesTreePort for PooledFilesClient {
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
}

/// Live hot-swapping [`Directory`] + [`UploadActivity`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledCatalogClient {
    pub(super) pool: AgentPool,
    pub(super) cached: CachedClient<CatalogClient>,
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

    pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease> {
        self.current()?.enter_shared(dataset)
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
        Ok(Box::new(self.current()?.enter_shared(dataset)?))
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
    pub(super) pool: AgentPool,
    pub(super) cached: CachedClient<AgentClient>,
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
