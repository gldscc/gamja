//! `:7000` `RpcServiceExtension` handlers for direct `1-hop` `SlabFabric` shard transport.

use crate::{
    client::slab::{
        PATH_SLAB_APPEND_STRIPE, PATH_SLAB_DELETE_SHARD, PATH_SLAB_ENSURE_HEADER,
        PATH_SLAB_READ_RANGE,
    },
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    },
};
use bytes::Bytes;
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian},
    io::Class,
};
use std::sync::Arc;

const MAX_HEADER_BYTES: usize = 4096;
const MAX_STRIPE_BODY_BYTES: usize = 960 * 1024;

/// Storage-agnostic server handler implemented by `gamja-agent` over `LocalSlabTransport`.
pub trait SlabShardRpcHandler: Send + Sync + 'static {
    fn ensure_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        header: &[u8],
    ) -> Result<()>;

    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        data: &[u8],
    ) -> Result<u64>;

    fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    fn delete_slab_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8)
    -> Result<()>;
}

/// `:7000` extension plugin mounting `/v1/slab/*` direct shard read/write routes.
pub struct SlabRpcExtension {
    handler: Arc<dyn SlabShardRpcHandler>,
    rbac: ExtensionRbacPolicy,
}

impl SlabRpcExtension {
    pub fn new(handler: Arc<dyn SlabShardRpcHandler>) -> Self {
        Self {
            handler,
            rbac: ExtensionRbacPolicy::AnyAuthenticatedPeer,
        }
    }

    pub fn with_rbac(mut self, rbac: ExtensionRbacPolicy) -> Self {
        self.rbac = rbac;
        self
    }
}

impl RpcServiceExtension for SlabRpcExtension {
    fn name(&self) -> &str {
        "slab-shard-transport"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        router.register(
            ExtensionRoute::new(
                PATH_SLAB_ENSURE_HEADER,
                self.rbac.clone(),
                Arc::new(EnsureHeaderHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Background)
            .with_max_body_bytes(4096 + 64),
        )?;
        router.register(
            ExtensionRoute::new(
                PATH_SLAB_APPEND_STRIPE,
                self.rbac.clone(),
                Arc::new(AppendStripeHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Background)
            .with_max_body_bytes(crate::wire::MAX_MESSAGE),
        )?;
        router.register(
            ExtensionRoute::new(
                PATH_SLAB_READ_RANGE,
                self.rbac.clone(),
                Arc::new(ReadRangeHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Other)
            .with_max_body_bytes(256),
        )?;
        router.register(
            ExtensionRoute::new(
                PATH_SLAB_DELETE_SHARD,
                self.rbac.clone(),
                Arc::new(DeleteShardHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P2)
            .with_io_class(Class::Background)
            .with_max_body_bytes(256),
        )?;
        Ok(())
    }
}

fn read_shard_target(r: &mut BinaryReader<'_>) -> Result<(ReplicaId, SlabId, u8)> {
    let replica = ReplicaId(r.read_bytes::<16>()?);
    let slab_id = SlabId(r.read_u64_be()?);
    let shard_index = r.read_u8()?;
    Ok((replica, slab_id, shard_index))
}

async fn run_blocking<F>(f: F) -> Result<Bytes>
where
    F: FnOnce() -> Result<Bytes> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::backend_message("slab RPC worker task failed"))?
}

struct EnsureHeaderHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for EnsureHeaderHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_ensure_header");
            let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
            let header = r.read_bytes_u16(MAX_HEADER_BYTES, "slab_segment_header", Endian::Big)?;
            r.finish()?;
            handler.ensure_segment_header(replica, slab_id, shard_index, header)?;
            Ok(Bytes::new())
        }))
    }
}

struct AppendStripeHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for AppendStripeHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_append_stripe");
            let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
            let data = r.read_bytes_u32(MAX_STRIPE_BODY_BYTES, "slab_stripe_data", Endian::Big)?;
            r.finish()?;
            let offset = handler.append_shard_stripe(replica, slab_id, shard_index, data)?;
            Ok(Bytes::copy_from_slice(&offset.to_be_bytes()))
        }))
    }
}

struct ReadRangeHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for ReadRangeHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_read_range");
            let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
            let offset = r.read_u64_be()?;
            let len = r.read_u32_be()? as usize;
            r.finish()?;
            let out = handler.read_shard_range(replica, slab_id, shard_index, offset, len)?;
            Ok(Bytes::from(out))
        }))
    }
}

struct DeleteShardHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for DeleteShardHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_delete_shard");
            let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
            r.finish()?;
            handler.delete_slab_shard(replica, slab_id, shard_index)?;
            Ok(Bytes::new())
        }))
    }
}
