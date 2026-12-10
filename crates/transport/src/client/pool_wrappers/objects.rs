use crate::client::{
    AgentPool, ObjectClient,
    pool::{CachedClient, resolve_cached},
};
use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result};
use std::{
    io::{Read, Write},
    num::NonZeroU64,
    sync::Arc,
};

/// Live hot-swapping [`ObjectService`] + [`ObjectPublication`] + [`ObjectCloning`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledObjectClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) epoch: Option<NonZeroU64>,
    pub(in crate::client) scope: Option<String>,
    pub(in crate::client) cached: CachedClient<ObjectClient>,
}

impl PooledObjectClient {
    fn current(&self) -> Result<Arc<ObjectClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.object_client(self.epoch, self.scope.as_deref())
        })
    }

    fn client_for_dataset(&self, dataset: DatasetId) -> Result<Arc<ObjectClient>> {
        if !self.pool.is_multi_group() {
            return self.current();
        }
        Ok(Arc::new(self.pool.object_client_for_dataset(
            dataset,
            self.epoch,
            self.scope.as_deref(),
        )?))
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
        self.client_for_dataset(dataset)?.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.client_for_dataset(dataset)?
            .put_object(dataset, key, input, condition, metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.client_for_dataset(dataset)?
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.client_for_dataset(object.dataset_id)?
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.client_for_dataset(dataset)?
            .delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.client_for_dataset(dataset)?
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.client_for_dataset(dataset)?
            .rename_object(dataset, source, destination)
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
        self.client_for_dataset(source.dataset_id)?.clone_object(
            domain,
            source,
            target,
            condition,
            application_metadata,
        )
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let client = match sources.first() {
            Some(first) => self.client_for_dataset(first.dataset_id)?,
            None => self.current()?,
        };
        client.compose_objects(domain, sources, target, condition, application_metadata)
    }
}

impl ObjectPublication for PooledObjectClient {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.client_for_dataset(request.dataset_id)?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        self.client_for_dataset(request.dataset_id)?
            .put_object_once(request, input)
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        self.client_for_dataset(request.dataset_id)?
            .put_composed_once(request, domain, sources)
    }
}
