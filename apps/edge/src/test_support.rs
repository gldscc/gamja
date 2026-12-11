//! Test-only harness (feature `test-support`) for gateway E2E suites that put a live
//! `gamja-edge` (`PeerRole::Edge`) in front of a real gateway listener: the client speaks
//! plaintext HTTP/1.1 or h2c to the edge, and the edge dials the gateway over cluster
//! HTTP/2 + mTLS from the given [`ClusterTlsSlot`].

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::missing_panics_doc)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gateway_kit::http::ClusterTlsSlot;
use http::{Request, StatusCode};
use http_body_util::Empty;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::config::{DownstreamTlsMode, EdgeConfig, UpstreamEndpoints};
use crate::router::{EdgeRole, RouterConfig};

/// A running `gamja-edge` daemon (its own Pingora runtime on a blocking-pool thread) bound on
/// loopback.
pub struct EdgeUnderTest {
    /// Plaintext HTTP/1.1 + h2c downstream listener.
    pub addr: SocketAddr,
    shutdown: Arc<Notify>,
    daemon: tokio::task::JoinHandle<model::Result<()>>,
}

impl EdgeUnderTest {
    /// Start a `role` edge whose upstreams are set by `upstreams` (typically pointing one
    /// service at a gateway listener with SNI `localhost`), dialing them over cluster mTLS
    /// with `edge_tls` (a `PeerRole::Edge` leaf). Returns once `/readyz` answers `200`.
    pub async fn start(
        role: EdgeRole,
        edge_tls: ClusterTlsSlot,
        upstreams: impl FnOnce(&mut UpstreamEndpoints),
    ) -> Self {
        Self::start_with_router(role, edge_tls, RouterConfig::unified_default(), upstreams).await
    }

    /// Start the same live edge harness with an explicit dedicated-host router configuration.
    pub async fn start_with_router(
        role: EdgeRole,
        edge_tls: ClusterTlsSlot,
        router: RouterConfig,
        upstreams: impl FnOnce(&mut UpstreamEndpoints),
    ) -> Self {
        crate::tls::install_rustls_ring_provider();
        let mut cfg = EdgeConfig::for_role(role);
        cfg.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.metrics_bind = Some(cfg.bind);
        cfg.downstream_tls = DownstreamTlsMode::Plaintext;
        // The loopback test client plays the outer TLS-terminating ingress (e.g. Cilium
        // Ingress), so its `X-Forwarded-Proto: https` is kept on the upstream hop.
        cfg.trusted_outer_cidrs = vec![ipnet::IpNet::from(std::net::IpAddr::from(
            std::net::Ipv4Addr::LOCALHOST,
        ))];
        cfg.upstream_tls = true;
        cfg.drain_timeout_seconds = 0;
        cfg.router = router;
        upstreams(&mut cfg.upstreams);
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let shutdown = Arc::new(Notify::new());
        let trigger = Arc::clone(&shutdown);
        let daemon = tokio::task::spawn_blocking(move || {
            crate::serve_with_shutdown_on_bound(
                cfg,
                Some(edge_tls),
                Some(trigger),
                |addr, probe| {
                    let _ = bound_tx.send((addr, probe));
                },
            )
        });
        let (addr, probe) = bound_rx.await.expect("edge listeners must bind");
        let edge = Self {
            addr,
            shutdown,
            daemon,
        };
        wait_for_readyz(probe.expect("edge probe listener must bind")).await;
        edge
    }

    /// One h2c (prior-knowledge HTTP/2) connection to the edge; clones multiplex streams.
    pub async fn h2c<B>(&self) -> hyper::client::conn::http2::SendRequest<B>
    where
        B: hyper::body::Body + Unpin + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(conn);
        sender
    }

    /// Stop the edge and wait for its daemon to drain and exit cleanly.
    pub async fn stop(mut self) {
        self.shutdown.notify_one();
        (&mut self.daemon).await.unwrap().unwrap();
    }
}

impl Drop for EdgeUnderTest {
    fn drop(&mut self) {
        // A test panic must stop Pingora before Tokio waits for its blocking thread.
        self.shutdown.notify_one();
    }
}

async fn wait_for_readyz(probe: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if let Ok(tcp) = TcpStream::connect(probe).await
            && let Ok((mut sender, conn)) =
                hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
        {
            tokio::spawn(conn);
            let req = Request::builder()
                .uri("/readyz")
                .header(http::header::HOST, "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap();
            if sender
                .send_request(req)
                .await
                .is_ok_and(|resp| resp.status() == StatusCode::OK)
            {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("edge {probe}/readyz never returned 200");
}
