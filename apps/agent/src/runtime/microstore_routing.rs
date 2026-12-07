//! `:7000` multi-disk request routing across healthy [`pool::MicroStoreShard`] instances.
#![forbid(unsafe_code)]

mod block;
mod table;
mod table_batch;

#[cfg(test)]
mod tests;

pub use block::{MicroStoreBlockRouter, MicroStoreBlockRouterConfig};
pub use table::MicroStoreTableRouter;

use contracts::{ObjectService, puts::PutPreparation, shard::ReadReply};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use pool::MicroStoreRouter;
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// Routes `:7000` object requests across healthy [`pool::MicroStoreShard`]s by `DatasetId`.
pub struct MicroStoreObjectRouter {
    router: Arc<MicroStoreRouter>,
}

impl MicroStoreObjectRouter {
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        Self { router }
    }

    fn resolve(&self, dataset: DatasetId) -> Result<Arc<dyn ObjectService>> {
        self.router
            .shard_for_dataset_healthy(dataset)
            .map(|shard| shard.pool.user_objects())
    }
}

impl ObjectService for MicroStoreObjectRouter {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some(
            self.resolve(dataset)
                .and_then(|svc| match svc.open_read(dataset, key) {
                    Some(r) => r,
                    None => Err(Error::NotFound),
                }),
        )
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.resolve(dataset)?.prepare_put(dataset, key, bytes)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.resolve(dataset)?.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.resolve(dataset)?
            .put_object(dataset, key, input, condition, app_meta)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        app_meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.resolve(dataset)?
            .put_object_bytes(dataset, key, input, condition, app_meta)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.resolve(object.dataset_id)?
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.resolve(dataset)?
            .delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.resolve(dataset)?
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.resolve(dataset)?
            .rename_object(dataset, source, destination)
    }
}
