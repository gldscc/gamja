#![forbid(unsafe_code)]
//! Typed `:7000` `ProjectionRpcHandler` routing `pool::projection::ProjectionStore`
//! operations deterministically in `O(1)` by `projection_id` across healthy [`pool::MicroStoreShard`]s
//! through each shard's replicated `KvDurabilityPort`.

use crate::catalog::Catalog;
use contracts::{
    containers::Directory,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    unified_view::{ProjectionId, ProjectionSource},
};
use model::{Error, Result};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard, projection::ProjectionStore};
use std::{collections::BTreeMap, sync::Arc};
use transport::ProjectionRpcHandler;

/// Typed `:7000` handler routing `/v1/projection/{read,write}` deterministically in `O(1)`
/// across [`MicroStoreRouter`] shards by [`ProjectionId`].
pub struct AgentProjectionRpc {
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    /// Serializes Create/Delete route pin transitions so a concurrent Delete cannot unpin
    /// a newly recreated projection with the same ID.
    mutation_lock: Mutex<()>,
}

impl AgentProjectionRpc {
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Self {
        Self {
            router,
            catalog,
            mutation_lock: Mutex::new(()),
        }
    }

    fn validate_source(&self, source: &ProjectionSource) -> Result<()> {
        match source {
            ProjectionSource::S3Bucket { bucket, .. } => {
                let _ = self.catalog.bucket(bucket)?;
                Ok(())
            }
            ProjectionSource::OciRepositoryTag { .. } => Ok(()),
        }
    }

    /// Deterministically resolve the single owning healthy [`MicroStoreShard`] for `id` in `O(1)`.
    pub fn shard_for_projection(&self, id: &ProjectionId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(id.as_str().as_bytes())
    }

    fn store_for_shard(shard: &MicroStoreShard) -> ProjectionStore {
        shard.projection_store()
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
                let shard = self.shard_for_projection(&id)?;
                match Self::store_for_shard(&shard).get_projection(&id) {
                    Ok(proj) => Ok(ProjectionRpcResp::Get(Some(proj))),
                    Err(Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                    Err(err) => Err(err),
                }
            }
            ProjectionRpcReq::Create(req) => {
                req.validate()?;
                self.validate_source(&req.spec.source)?;
                let _guard = self.mutation_lock.lock();
                let shard = self
                    .router
                    .pin_key_healthy(req.spec.projection_id.as_str().as_bytes())?;
                Ok(ProjectionRpcResp::Create(
                    Self::store_for_shard(&shard).create_projection(&req)?,
                ))
            }
            ProjectionRpcReq::Delete(req) => {
                req.validate()?;
                let _guard = self.mutation_lock.lock();
                let shard = self.shard_for_projection(&req.projection_id)?;
                match Self::store_for_shard(&shard).delete_projection(&req) {
                    Ok(()) => {
                        self.router
                            .unpin_key(req.projection_id.as_str().as_bytes())?;
                        Ok(ProjectionRpcResp::Unit)
                    }
                    Err(Error::NotFound) => {
                        self.router
                            .unpin_key(req.projection_id.as_str().as_bytes())?;
                        Err(Error::NotFound)
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }
}
