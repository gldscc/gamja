//! Agent-side `:7000` `/v1/sqs/*` [`SqsRpcExtension`] constructor with deterministic
//! multi-disk [`MicroStoreRouter`] shard routing (zero Disk-0 pinning).
#![forbid(unsafe_code)]

use contracts::{
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::{PlatformTableEnsurePort, TablePort},
};
use model::Result;
use pool::MicroStoreRouter;
use sqs::{SqsConfig, SqsEngine, SqsRpcExtension, SqsStoreRouter};
use std::sync::Arc;
use volume::Store;

/// Deterministic multi-disk shard router delegating every queue's `OverlayWal` cells to
/// [`MicroStoreRouter::shard_for_key_healthy`] across all healthy shards.
pub struct MicroStoreSqsRouter {
    router: Arc<MicroStoreRouter>,
}

impl MicroStoreSqsRouter {
    pub fn new(router: Arc<MicroStoreRouter>) -> Self {
        Self { router }
    }
}

impl SqsStoreRouter for MicroStoreSqsRouter {
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        let route_key = pool::microstore::sqs_queue_route_key(shard_key);
        let shard = self.router.pin_key_healthy(&route_key)?;
        Ok((shard.engine_composition_store().0, shard.kv_durability()))
    }

    fn unpin_queue(&self, shard_key: &[u8]) -> Result<()> {
        let route_key = pool::microstore::sqs_queue_route_key(shard_key);
        self.router.unpin_key(&route_key)
    }
}

/// Build the `:7000` `/v1/sqs/*` RPC extension backed by unconditional [`MicroStoreRouter`],
/// `storage.slab_plane.fabric`, and the node's `TablePort` + `PlatformTableEnsurePort`.
pub fn build_sqs_extension(
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
) -> SqsRpcExtension {
    let mut config = SqsConfig::default();
    if let Ok(region) = std::env::var(model::env::SQS_REGION)
        && !region.trim().is_empty()
    {
        config.region = region;
    }
    if let Ok(base) = std::env::var(model::env::SQS_ENDPOINT_BASE)
        && !base.trim().is_empty()
    {
        config.endpoint_base = base;
    }
    let store_router: Arc<dyn SqsStoreRouter> = Arc::new(MicroStoreSqsRouter::new(router));
    let engine = SqsEngine::open_with_router(store_router, slab, table, ensure, config);
    SqsRpcExtension::new(engine)
}
