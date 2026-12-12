use crate::{RdbGatewayConfig, RdbGatewayNode, pgwire::codec::PG_SSL_REQUEST};
use gateway_kit::http::{PeerRole, test_support::readiness::assert_delayed_master_startup};
use model::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use transport::MultiplexServices;

#[tokio::test]
async fn delayed_master_startup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert_delayed_master_startup(
        PeerRole::GatewayRdb,
        dir.path(),
        MultiplexServices::default(),
        |binds| {
            let mut cfg = RdbGatewayConfig::default();
            binds.apply(&mut cfg.base);
            cfg.data_api_bind.set_port(0);
            cfg.auth.public_origin = "http://127.0.0.1".into();
            cfg.auth.allow_insecure_loopback = true;
            RdbGatewayNode::start(cfg)
        },
        |gw, client| async move {
            let mut stream = TcpStream::connect(client.protocol_addr).await?;
            // PostgreSQL SSLRequest contains the four-byte length and four-byte request code.
            stream.write_u32(8).await?;
            stream.write_i32(PG_SSL_REQUEST).await?;
            assert_eq!(stream.read_u8().await?, b'S');
            drop(stream);
            gw.shutdown().await
        },
    )
    .await
}
