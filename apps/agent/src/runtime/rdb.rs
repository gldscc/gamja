//! Agent-side `:7000` `/v1/rdb/*` [`RdbRpcExtension`] constructor with deterministic
//! multi-disk [`MicroStoreRouter`] shard routing (zero primary fallback).
#![forbid(unsafe_code)]

use contracts::{
    rdb::RdbPort,
    slab::SlabPort,
    sqs::SqsPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use model::Result;
use pool::MicroStoreRouter;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, SingleStoreRouter};
use std::sync::Arc;
use transport::RdbRpcExtension;
use volume::Store;

/// Deterministic multi-disk shard router delegating every `(root_db_id, table_oid)` shard key
/// directly to [`MicroStoreRouter::shard_for_key_healthy`] with zero primary fallback.
struct MicroStoreRdbRouter {
    router: Arc<MicroStoreRouter>,
}

impl RdbStoreRouter for MicroStoreRdbRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let shard = self.router.shard_for_key_healthy(shard_key)?;
        Ok(Arc::clone(&shard.store))
    }
}

/// Dependencies required to mount `:7000` `/v1/rdb/*` on `gamja-agent`.
pub struct RdbExtensionDeps {
    pub single_store: Arc<Store>,
    pub microstore_router: Option<Arc<MicroStoreRouter>>,
    pub slab: Arc<dyn SlabPort>,
    pub table: Arc<dyn TablePort>,
    pub ensure: Arc<dyn PlatformTableEnsurePort>,
    pub sqs: Arc<dyn SqsPort>,
}

/// Build the `:7000` `/v1/rdb/*` RPC extension backed by deterministic multi-disk
/// `MicroStoreRouter` (or single-disk store), `SlabFabric`, `_gamja.rdb.*` platform tables,
/// and `SqsEngine` transactional outbox delivery.
pub fn build_rdb_extension(deps: RdbExtensionDeps) -> RdbRpcExtension {
    let mut config = RdbConfig::default();
    if let Ok(region) = std::env::var(model::env::RDB_REGION)
        && !region.trim().is_empty()
    {
        config.region = region;
    }
    if let Ok(cluster) = std::env::var(model::env::RDB_CLUSTER)
        && !cluster.trim().is_empty()
    {
        config.default_cluster = cluster;
    }
    let store_router: Arc<dyn RdbStoreRouter> = match deps.microstore_router {
        Some(router) => Arc::new(MicroStoreRdbRouter { router }),
        None => Arc::new(SingleStoreRouter::new(deps.single_store)),
    };
    let platform_tables = PlatformTableClient::new(deps.table, deps.ensure);
    let engine = RdbEngine::open(
        store_router,
        deps.slab,
        platform_tables,
        Some(deps.sqs),
        config,
    );
    RdbRpcExtension::new(engine as Arc<dyn RdbPort>)
}
