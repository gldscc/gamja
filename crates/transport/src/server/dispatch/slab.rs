//! `:7000` `RpcServiceExtension` handlers for direct `1-hop` `SlabFabric` shard transport.

use crate::{
    client::slab::{
        PATH_SLAB_APPEND_STRIPE, PATH_SLAB_DELETE_SHARD, PATH_SLAB_DESCRIBE_SLAB,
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
use pki::PeerRole;
use std::sync::Arc;

const MAX_HEADER_BYTES: usize = 4096;
const MAX_STRIPE_BODY_BYTES: usize = 960 * 1024;

/// Storage-agnostic server handler implemented by `gamja-agent` over `LocalSlabTransport`.
pub trait SlabShardRpcHandler: Send + Sync + 'static {
    fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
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

    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>>;
}

/// `:7000` extension plugin mounting `/v1/slab/*` direct shard read/write routes
/// restricted to storage peers (`PeerRole::Agent`) by default (`SF-15`).
pub struct SlabRpcExtension {
    handler: Arc<dyn SlabShardRpcHandler>,
    rbac: ExtensionRbacPolicy,
}

impl SlabRpcExtension {
    pub fn new(handler: Arc<dyn SlabShardRpcHandler>) -> Self {
        Self {
            handler,
            rbac: ExtensionRbacPolicy::roles([PeerRole::Agent]),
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
                PATH_SLAB_APPEND_STRIPE,
                self.rbac.clone(),
                Arc::new(AppendStripeHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Other)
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
        router.register(
            ExtensionRoute::new(
                PATH_SLAB_DESCRIBE_SLAB,
                self.rbac.clone(),
                Arc::new(DescribeSlabHandler(Arc::clone(&self.handler))),
            )
            .with_qos(QosTier::P1)
            .with_io_class(Class::Other)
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

struct AppendStripeHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for AppendStripeHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_append_stripe");
            let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
            let segment_header =
                r.read_bytes_u16(MAX_HEADER_BYTES, "slab_segment_header", Endian::Big)?;
            let stripe_header =
                r.read_bytes_u16(MAX_HEADER_BYTES, "slab_stripe_header", Endian::Big)?;
            let data = r.read_bytes_u32(MAX_STRIPE_BODY_BYTES, "slab_stripe_data", Endian::Big)?;
            r.finish()?;
            let offset = handler.append_shard_stripe(
                replica,
                slab_id,
                shard_index,
                segment_header,
                stripe_header,
                data,
            )?;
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

struct DescribeSlabHandler(Arc<dyn SlabShardRpcHandler>);

impl CustomRouteHandler for DescribeSlabHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let handler = Arc::clone(&self.0);
        Box::pin(run_blocking(move || {
            let mut r = BinaryReader::new(&ctx.body, "slab_describe_slab");
            let replica = ReplicaId(r.read_bytes::<16>()?);
            let slab_id = SlabId(r.read_u64_be()?);
            r.finish()?;
            let encoded = handler.describe_slab(replica, slab_id)?;
            Ok(Bytes::from(encoded))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::{ClientConfig, SlabClient},
        server::{MultiplexServices, ServerConfig, start_multiplex_tls},
    };
    use pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, now_secs};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    struct StubHandler;

    impl SlabShardRpcHandler for StubHandler {
        fn append_shard_stripe(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
            _segment_header: &[u8],
            _stripe_header: &[u8],
            _data: &[u8],
        ) -> Result<u64> {
            Ok(42)
        }

        fn read_shard_range(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
            _offset: u64,
            len: usize,
        ) -> Result<Vec<u8>> {
            Ok(vec![0u8; len])
        }

        fn delete_slab_shard(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
        ) -> Result<()> {
            Ok(())
        }

        fn describe_slab(&self, _replica: ReplicaId, _slab_id: SlabId) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    fn sign_peer(
        ca: &CaAuthority,
        serial: u64,
        role: PeerRole,
        node: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| vec![])?;
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id: node,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }

    #[test]
    fn slab_append_stripe_rejects_non_agent_peers_and_allows_agent() -> Result<()> {
        let (mat, ca) = CaAuthority::generate("slab-rbac-test-ca", now_secs())?;
        let ca_pem = mat.cert_pem.into_bytes();
        let (srv_cert, srv_key) = sign_peer(&ca, 1, PeerRole::Agent, "agent-srv")?;
        let (agent_cert, agent_key) = sign_peer(&ca, 2, PeerRole::Agent, "agent-cli")?;
        let (s3_cert, s3_key) = sign_peer(&ca, 3, PeerRole::GatewayS3, "gw-s3")?;

        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            MultiplexServices::builder()
                .with_extension(&SlabRpcExtension::new(Arc::new(StubHandler)))?
                .build(),
            &srv_cert,
            &srv_key,
            &ca_pem,
        )?;

        let mut s3_cfg = ClientConfig::mtls(srv.address());
        s3_cfg.timeout = Duration::from_secs(5);
        let s3_tls = pki::tls::client(&ca_pem, &s3_cert, &s3_key)?;
        let s3_client = SlabClient::with_tls_config(s3_cfg, Some(s3_tls))?;
        let err = s3_client
            .append_shard_stripe(ReplicaId([1; 16]), SlabId(1), 0, b"hdr", b"st_hdr", b"data")
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected GatewayS3 to be rejected on /v1/slab/append_stripe, got {err:?}"
        );

        let mut agent_cfg = ClientConfig::mtls(srv.address());
        agent_cfg.timeout = Duration::from_secs(5);
        let agent_tls = pki::tls::client(&ca_pem, &agent_cert, &agent_key)?;
        let agent_client = SlabClient::with_tls_config(agent_cfg, Some(agent_tls))?;
        let offset = agent_client.append_shard_stripe(
            ReplicaId([1; 16]),
            SlabId(1),
            0,
            b"hdr",
            b"st_hdr",
            b"data",
        )?;
        assert_eq!(offset, 42);
        Ok(())
    }
}
