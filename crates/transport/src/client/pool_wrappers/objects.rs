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
}

impl ObjectService for PooledObjectClient {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        let client = self.current().ok()?;
        client.cloning().map(|_| self as &dyn ObjectCloning)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    delegate_pooled! {
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo>;
        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &mut dyn Read,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo>;
        fn put_object_bytes(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &[u8],
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo>;
        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()>;
        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            condition: ObjectCondition,
        ) -> Result<()>;
        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<ObjectPage>;
        fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()>;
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

    delegate_pooled! {
        fn clone_object(
            &self,
            domain: [u8; 16],
            source: &ObjectInfo,
            target: &str,
            condition: ObjectCondition,
            application_metadata: &[u8],
        ) -> Result<ObjectInfo>;
        fn compose_objects(
            &self,
            domain: [u8; 16],
            sources: &[ObjectInfo],
            target: &str,
            condition: ObjectCondition,
            application_metadata: &[u8],
        ) -> Result<ObjectInfo>;
    }
}

impl ObjectPublication for PooledObjectClient {
    delegate_pooled! {
        fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>>;
        fn put_object_once(
            &self,
            request: &PublicationRequest,
            input: &mut dyn Read,
        ) -> Result<ObjectInfo>;
        fn put_composed_once(
            &self,
            request: &PublicationRequest,
            domain: [u8; 16],
            sources: &[ObjectInfo],
        ) -> Result<ObjectInfo>;
    }
}
