#![forbid(unsafe_code)]
//! Typed `:7000` `ProjectionRpcHandler` routing `pool::projection::ProjectionStore`
//! operations across healthy [`pool::MicroStoreShard`]s by target dataset.

use crate::catalog::Catalog;
use contracts::{
    containers::Directory,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    unified_view::ProjectionSource,
};
use model::{DatasetId, Error, Result};
use pool::{MicroStoreRouter, MicroStoreShard, projection::ProjectionStore};
use std::{collections::BTreeMap, sync::Arc};
use transport::ProjectionRpcHandler;

/// Typed `:7000` handler routing `/v1/projection/{read,write}` across [`MicroStoreRouter`] shards.
pub struct AgentProjectionRpc {
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
}

impl AgentProjectionRpc {
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Self {
        Self { router, catalog }
    }

    fn shard_for_source(&self, source: &ProjectionSource) -> Result<Arc<MicroStoreShard>> {
        let dataset = match source {
            ProjectionSource::S3Bucket { bucket, .. } => {
                self.catalog.bucket(bucket).unwrap_or(DatasetId::SYSTEM)
            }
            ProjectionSource::OciRepositoryTag { .. } => DatasetId::SYSTEM,
        };
        self.router.shard_for_dataset_healthy(dataset)
    }

    fn store_for_shard(shard: &MicroStoreShard) -> ProjectionStore {
        shard.pool.projection_store()
    }
}

impl ProjectionRpcHandler for AgentProjectionRpc {
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for shard in self.router.healthy_shards() {
                    for proj in Self::store_for_shard(&shard).list_projections()? {
                        by_id.insert(proj.projection_id.as_str().to_owned(), proj);
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Get(id) => {
                for shard in self.router.healthy_shards() {
                    match Self::store_for_shard(&shard).get_projection(&id) {
                        Ok(proj) => return Ok(ProjectionRpcResp::Get(Some(proj))),
                        Err(Error::NotFound) => continue,
                        Err(err) => return Err(err),
                    }
                }
                Ok(ProjectionRpcResp::Get(None))
            }
            ProjectionRpcReq::Create(req) => {
                let shard = self.shard_for_source(&req.spec.source)?;
                Ok(ProjectionRpcResp::Create(
                    Self::store_for_shard(&shard).create_projection(&req)?,
                ))
            }
            ProjectionRpcReq::Delete(req) => {
                for shard in self.router.healthy_shards() {
                    match Self::store_for_shard(&shard).delete_projection(&req) {
                        Ok(()) => return Ok(ProjectionRpcResp::Unit),
                        Err(Error::NotFound) => continue,
                        Err(err) => return Err(err),
                    }
                }
                Err(Error::NotFound)
            }
        }
    }
}
