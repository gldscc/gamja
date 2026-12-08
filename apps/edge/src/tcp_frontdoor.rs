#![forbid(unsafe_code)]
//! Multi-tenant TCP TLS front-door (`:5432` PostgreSQL `pgwire` & `:6379` Valkey/Redis `kvstore`)
//! mounted strictly under `gamja-edge --role data`.
//!
//! Enforces fail-closed pre-auth defense (global `Semaphore`, bounded per-IP RAII connection cap,
//! `5s` pre-auth deadline, zero plaintext forwarding, `3s` upstream connect timeout, `16 KiB`
//! copy buffers, cluster mTLS via `PeerRole::Edge` / `ArcSwap` cert rotation, and graceful drain).

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use model::{Error, Result};
use pingora_core::server::{ListenFds, ShutdownWatch};
use pingora_core::services::Service;
use rustls::ServerConfig;
use rustls::server::Acceptor;
use streaming::net::accept_resilient;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::config::UpstreamTarget;
use crate::listener::bind_serving_listener;
use crate::probes::EdgeMetrics;
use crate::router::EdgeRole;
pub use crate::tcp_config::{PerIpGuard, PerIpTracker};
use crate::tcp_config::{TCP_COPY_BUFFER_BYTES, TcpListenerConfig, TcpProtocol};
use crate::tls::UpstreamCertStore;

/// PostgreSQL v3 `SSLRequest` startup packet (`len=8`, `code=80877103`).
pub const PG_SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// Shared state for a TCP TLS front-door listener.
pub struct TcpFrontdoorShared {
    pub protocol: TcpProtocol,
    pub listener_cfg: TcpListenerConfig,
    pub server_tls: Arc<ServerConfig>,
    pub upstream_certs: Option<Arc<UpstreamCertStore>>,
    pub upstream_tls: bool,
    pub semaphore: Arc<Semaphore>,
    pub per_ip: Arc<PerIpTracker>,
    pub preauth_timeout: Duration,
    pub connect_timeout: Duration,
    pub drain_timeout: Duration,
    pub metrics: Arc<EdgeMetrics>,
}

/// Pingora-managed TCP TLS front-door service bound synchronously before `server.run()`.
pub struct TcpFrontdoorService {
    name: String,
    bound_addr: SocketAddr,
    listener: Option<StdTcpListener>,
    shared: Arc<TcpFrontdoorShared>,
}

impl TcpFrontdoorService {
    /// Synchronously bind the TCP listener, enforcing `--role data` fail-closed at runtime.
    pub fn bind(role: EdgeRole, shared: Arc<TcpFrontdoorShared>) -> Result<Self> {
        if role != EdgeRole::Data {
            return Err(Error::InvalidArgument(
                "TCP data front-door listeners cannot be mounted under --role control".into(),
            ));
        }
        let listener = bind_serving_listener(shared.listener_cfg.bind)?;
        let bound_addr = listener.local_addr().unwrap_or(shared.listener_cfg.bind);
        let name = format!("tcp-frontdoor-{}", shared.protocol.as_str());
        Ok(Self {
            name,
            bound_addr,
            listener: Some(listener),
            shared,
        })
    }

    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }
}

#[async_trait]
impl Service for TcpFrontdoorService {
    async fn start_service(
        &mut self,
        _fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
    ) {
        let Some(std_listener) = self.listener.take() else {
            return;
        };
        let tokio_listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                model::log::error(
                    "gamja-edge",
                    "failed to register TCP front-door listener on runtime",
                    &[
                        model::log::Field::str("protocol", self.shared.protocol.as_str()),
                        model::log::Field::display("bind", &self.bound_addr),
                        model::log::Field::display("error", &e),
                    ],
                );
                self.shared.metrics.set_ready(false);
                return;
            }
        };

        if !*shutdown.borrow() {
            self.shared.metrics.mark_pending_listener_ready();
        }
        model::log::info(
            "gamja-edge",
            "TCP TLS front-door listening",
            &[
                model::log::Field::str("protocol", self.shared.protocol.as_str()),
                model::log::Field::display("bind", &self.bound_addr),
            ],
        );

        serve_tcp_listener(tokio_listener, Arc::clone(&self.shared), shutdown).await;
        self.shared.metrics.set_ready(false);
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(vec![self.bound_addr.to_string()])
    }
}

/// Accept loop + bounded graceful drain for a TCP TLS front-door listener.
pub async fn serve_tcp_listener(
    listener: TcpListener,
    shared: Arc<TcpFrontdoorShared>,
    mut shutdown: ShutdownWatch,
) {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            (stream, peer_addr) = accept_resilient(&listener) => {
                let Ok(global_permit) = Arc::clone(&shared.semaphore).try_acquire_owned() else {
                    shared.metrics.inc_tcp_rejected();
                    drop(stream);
                    continue;
                };
                let Some(ip_guard) = shared.per_ip.try_acquire(peer_addr.ip()) else {
                    shared.metrics.inc_tcp_rejected();
                    drop(global_permit);
                    drop(stream);
                    continue;
                };
                shared.metrics.inc_tcp_connections();
                let ctx = Arc::clone(&shared);
                tasks.spawn(async move {
                    let _permits = (global_permit, ip_guard);
                    handle_connection(stream, ctx).await;
                });
            }
        }
    }

    drop(listener);
    let drain_res = tokio::time::timeout(shared.drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drain_res.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

enum UpstreamStream {
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Plain(TcpStream),
}

async fn handle_connection(client: TcpStream, shared: Arc<TcpFrontdoorShared>) {
    let _ = client.set_nodelay(true);
    let preauth =
        tokio::time::timeout(shared.preauth_timeout, preauth_handshake(client, &shared)).await;
    let (mut client_tls, target) = match preauth {
        Ok(Ok(pair)) => pair,
        Ok(Err(_)) | Err(_) => {
            shared.metrics.inc_tcp_rejected();
            return;
        }
    };

    let upstream =
        tokio::time::timeout(shared.connect_timeout, connect_upstream(&target, &shared)).await;
    let upstream_io = match upstream {
        Ok(Ok(io)) => io,
        Ok(Err(_)) | Err(_) => {
            shared.metrics.inc_upstream_errors();
            return;
        }
    };

    match upstream_io {
        UpstreamStream::Tls(mut u) => {
            let _ = copy_bidirectional_with_sizes(
                &mut client_tls,
                &mut *u,
                TCP_COPY_BUFFER_BYTES,
                TCP_COPY_BUFFER_BYTES,
            )
            .await;
        }
        UpstreamStream::Plain(mut u) => {
            let _ = copy_bidirectional_with_sizes(
                &mut client_tls,
                &mut u,
                TCP_COPY_BUFFER_BYTES,
                TCP_COPY_BUFFER_BYTES,
            )
            .await;
        }
    }
}

async fn preauth_handshake(
    mut client: TcpStream,
    shared: &TcpFrontdoorShared,
) -> Result<(ServerTlsStream<TcpStream>, UpstreamTarget)> {
    let mut first = [0u8; 1];
    let n = client
        .peek(&mut first)
        .await
        .map_err(|e| Error::backend_message(format!("peek failed: {e}")))?;
    if n == 0 {
        return Err(Error::InvalidArgument(
            "client closed before pre-auth".into(),
        ));
    }

    match shared.protocol {
        TcpProtocol::Pgwire => match first[0] {
            0x00 => {
                let mut hdr = [0u8; 8];
                client
                    .read_exact(&mut hdr)
                    .await
                    .map_err(|e| Error::backend_message(format!("pgwire header read: {e}")))?;
                if hdr != PG_SSL_REQUEST {
                    return Err(Error::InvalidArgument(
                        "plaintext pgwire rejected fail-closed".into(),
                    ));
                }
                client
                    .write_all(b"S")
                    .await
                    .map_err(|e| Error::backend_message(format!("pgwire SSL ack: {e}")))?;
                client
                    .flush()
                    .await
                    .map_err(|e| Error::backend_message(format!("pgwire SSL flush: {e}")))?;
            }
            TLS_HANDSHAKE_RECORD => {}
            _ => {
                return Err(Error::InvalidArgument(
                    "unexpected pgwire initial byte rejected fail-closed".into(),
                ));
            }
        },
        TcpProtocol::Kvstore => {
            if first[0] != TLS_HANDSHAKE_RECORD {
                return Err(Error::InvalidArgument(
                    "plaintext kvstore rejected fail-closed".into(),
                ));
            }
        }
    }

    let start = LazyConfigAcceptor::new(Acceptor::default(), client)
        .await
        .map_err(|e| Error::InvalidArgument(format!("TLS ClientHello failed: {e}").into()))?;
    let sni = start.client_hello().server_name().map(str::to_owned);
    let target = shared
        .listener_cfg
        .resolve_upstream(sni.as_deref())
        .cloned()
        .ok_or_else(|| Error::InvalidArgument("unknown or missing TLS SNI".into()))?;
    let tls_stream = start
        .into_stream(Arc::clone(&shared.server_tls))
        .await
        .map_err(|e| {
            Error::InvalidArgument(format!("external TLS handshake failed: {e}").into())
        })?;
    Ok((tls_stream, target))
}

async fn connect_upstream(
    target: &UpstreamTarget,
    shared: &TcpFrontdoorShared,
) -> Result<UpstreamStream> {
    let resolved = resolve_upstream_addr(&target.addr, shared.upstream_tls).await?;
    let mut stream = TcpStream::connect(resolved)
        .await
        .map_err(|e| Error::backend_message(format!("upstream connect {resolved}: {e}")))?;
    let _ = stream.set_nodelay(true);

    if !shared.upstream_tls {
        return Ok(UpstreamStream::Plain(stream));
    }

    if shared.protocol == TcpProtocol::Pgwire {
        stream
            .write_all(&PG_SSL_REQUEST)
            .await
            .map_err(|e| Error::backend_message(format!("upstream SSLRequest write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| Error::backend_message(format!("upstream SSLRequest flush: {e}")))?;
        let mut ack = [0u8; 1];
        stream
            .read_exact(&mut ack)
            .await
            .map_err(|e| Error::backend_message(format!("upstream SSLRequest ack: {e}")))?;
        if ack != *b"S" {
            return Err(Error::backend_message(
                "upstream gw-rdb refused TLS upgrade (expected 'S')",
            ));
        }
    }

    let store = shared
        .upstream_certs
        .as_ref()
        .ok_or_else(|| Error::backend_message("upstream mTLS cert store missing"))?;
    let client_cfg = Arc::clone(&store.current().rustls_client_config);
    let server_name = pki::tls::parse_server_name(&target.sni)?;
    let tls = TlsConnector::from(client_cfg)
        .connect(server_name, stream)
        .await
        .map_err(|e| Error::backend_message(format!("upstream mTLS handshake: {e}")))?;
    Ok(UpstreamStream::Tls(Box::new(tls)))
}

async fn resolve_upstream_addr(addr: &str, upstream_tls: bool) -> Result<SocketAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        if !upstream_tls && !sock.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "plaintext TCP upstream restricted to loopback".into(),
            ));
        }
        return Ok(sock);
    }
    let resolved = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| Error::backend_message(format!("upstream DNS resolve `{addr}`: {e}")))?
        .next()
        .ok_or_else(|| {
            Error::backend_message(format!("upstream DNS `{addr}` returned no addrs"))
        })?;
    if !upstream_tls && !resolved.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "plaintext TCP upstream resolved outside loopback".into(),
        ));
    }
    Ok(resolved)
}
