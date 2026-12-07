//! Agent-side `:7000` `/v1/sqs/*` [`SqsRpcExtension`] constructor.

use contracts::{
    slab::SlabPort,
    table::{PlatformTableEnsurePort, TablePort},
};
use sqs::{SqsConfig, SqsEngine, SqsRpcExtension};
use std::sync::Arc;
use volume::Store;

/// Build the `:7000` `/v1/sqs/*` RPC extension backed by `owner.raw_store()`,
/// `storage.slab_plane.fabric`, and the node's `TablePort` + `PlatformTableEnsurePort`.
pub fn build_sqs_extension(
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
) -> SqsRpcExtension {
    let mut config = SqsConfig::default();
    if let Ok(region) = std::env::var("GAMJA_SQS_REGION")
        && !region.trim().is_empty()
    {
        config.region = region;
    }
    if let Ok(base) = std::env::var("GAMJA_SQS_ENDPOINT_BASE")
        && !base.trim().is_empty()
    {
        config.endpoint_base = base;
    }
    let engine = SqsEngine::open(store, slab, table, ensure, config);
    SqsRpcExtension::new(engine)
}
