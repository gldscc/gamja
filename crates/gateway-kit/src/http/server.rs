//! Unified HTTP/2 + HTTP/1.1 connection server, hot-reloadable mTLS listener loop,
//! fail-closed `PeerRole` allowlist enforcement, and graceful drain.

use super::h2::{Http2Tuning, build_auto_http_builder, normalize_h2_authority_host};
use bytes::Bytes;
use contracts::controller::PeerRole;
use http::{Request, Response, StatusCode};
use http_body_util::{Either, Full};
use hyper::{
    body::{Body, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Tuning parameters for legacy [`serve_http1`] and [`serve_http1_mtls`] entrypoints.
#[derive(Clone, Copy, Debug)]
pub struct Http1ServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
}

/// Unified HTTP/2 + HTTP/1.1 server configuration for [`serve_http`] and [`serve_http_mtls`].
#[derive(Clone, Debug)]
pub struct HttpServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
    pub http2: Http2Tuning,
    /// Fail closed when starting plaintext [`serve_http`] on a non-loopback listener.
    pub require_tls_on_non_loopback: bool,
    /// Optional mTLS client certificate [`PeerRole`] allowlist enforced fail-closed with `403`.
    pub allowed_roles: Option<Vec<PeerRole>>,
}

impl HttpServerConfig {
    /// Construct a server config using the bounded [`Http2Tuning::api`] preset.
    pub fn api(max_connections: usize, header_timeout: Duration, drain_timeout: Duration) -> Self {
        Self {
            max_connections,
            header_timeout,
            drain_timeout,
            http2: Http2Tuning::api(),
            require_tls_on_non_loopback: true,
            allowed_roles: None,
        }
    }

    /// Construct a server config using the bounded [`Http2Tuning::streaming`] preset.
    pub fn streaming(
        max_connections: usize,
        header_timeout: Duration,
        drain_timeout: Duration,
    ) -> Self {
        Self {
            max_connections,
            header_timeout,
            drain_timeout,
            http2: Http2Tuning::streaming(),
            require_tls_on_non_loopback: true,
            allowed_roles: None,
        }
    }

    /// Convert an [`Http1ServerConfig`] into an [`HttpServerConfig`] with bounded API HTTP/2 tuning.
    pub fn from_http1(cfg: Http1ServerConfig) -> Self {
        Self {
            max_connections: cfg.max_connections,
            header_timeout: cfg.header_timeout,
            drain_timeout: cfg.drain_timeout,
            http2: Http2Tuning::api(),
            require_tls_on_non_loopback: false,
            allowed_roles: None,
        }
    }

    /// Restrict accepted mTLS peers to the specified [`PeerRole`] allowlist (fail-closed `403`).
    pub fn with_allowed_roles(mut self, roles: impl Into<Vec<PeerRole>>) -> Self {
        self.allowed_roles = Some(roles.into());
        self
    }

    /// Override whether plaintext [`serve_http`] rejects non-loopback listeners.
    pub fn with_require_tls_on_non_loopback(mut self, require: bool) -> Self {
        self.require_tls_on_non_loopback = require;
        self
    }
}

fn reject_response<B>(status: StatusCode, msg: &'static [u8]) -> Response<Either<B, Full<Bytes>>> {
    let mut resp = Response::new(Either::Right(Full::new(Bytes::from_static(msg))));
    *resp.status_mut() = status;
    resp
}

async fn serve_http_connection<I, F, Fut, B>(
    stream: I,
    config: &HttpServerConfig,
    mut conn_stop: watch::Receiver<bool>,
    make_resp: F,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Either<B, Full<Bytes>>>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let mut builder = build_auto_http_builder(&config.http2);
    builder.http1().header_read_timeout(config.header_timeout);

    let handler = Arc::new(make_resp);
    let svc = service_fn(move |req: Request<Incoming>| {
        let h = Arc::clone(&handler);
        async move { Ok::<_, std::convert::Infallible>(h(req).await) }
    });
    let conn = builder.serve_connection(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(config.drain_timeout, conn.as_mut()).await;
        }
    }
}

async fn run_accept_loop<F, Fut>(
    listener: TcpListener,
    max_connections: usize,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
    on_conn: F,
) -> Result<()>
where
    F: Fn(tokio::net::TcpStream, SocketAddr, watch::Receiver<bool>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let on_conn = Arc::new(on_conn);
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, peer) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cb = Arc::clone(&on_conn);
                let conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    cb(stream, peer, conn_stop).await;
                });
            }
        }
        while conns.try_join_next().is_some() {}
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

/// Serve hardened HTTP/2 + HTTP/1.1 plaintext connections (strictly loopback-only when
/// `config.require_tls_on_non_loopback` is `true`) with RFC 9113 `:authority` -> `Host`
/// normalization, peer [`SocketAddr`] injection, and graceful shutdown drain.
pub async fn serve_http<H, Fut, B>(
    listener: TcpListener,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if config.require_tls_on_non_loopback {
        let local = listener.local_addr().map_err(Error::backend)?;
        if !local.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "plaintext serve_http requires a loopback bind when mTLS is required".into(),
            ));
        }
    }

    let max_conns = config.max_connections;
    let drain_timeout = config.drain_timeout;
    let config = Arc::new(config);
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        max_conns,
        drain_timeout,
        stopping,
        move |stream, peer, conn_stop| {
            let h = Arc::clone(&handler);
            let cfg = Arc::clone(&config);
            async move {
                let peer_addr = Some(peer);
                serve_http_connection(stream, &cfg, conn_stop, move |mut req| {
                    let h = Arc::clone(&h);
                    async move {
                        if let Err(status) = normalize_h2_authority_host(&mut req) {
                            return reject_response(status, b"invalid host or :authority");
                        }
                        req.extensions_mut().insert(peer);
                        h(req, peer_addr).await.map(Either::Left)
                    }
                })
                .await;
            }
        },
    )
    .await
}

/// Serve hardened HTTP/1.1 + HTTP/2 plaintext connections using [`Http1ServerConfig`].
pub async fn serve_http1<H, Fut>(
    listener: TcpListener,
    config: Http1ServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    serve_http(
        listener,
        HttpServerConfig::from_http1(config),
        stopping,
        handler,
    )
    .await
}

/// Serve hardened HTTP/2 (`h2`) + HTTP/1.1 (`http/1.1`) over hot-reloadable cluster mTLS
/// (`Arc<ArcSwap<TlsAcceptor>>`), extracting verified SPIFFE [`pki::PeerPrincipal`] into
/// request extensions, enforcing `config.allowed_roles` fail-closed (`403 Forbidden`),
/// normalizing HTTP/2 `:authority` -> `Host` (`400 Bad Request` on mismatch/duplicate),
/// and draining gracefully on shutdown.
#[cfg(feature = "http-mtls")]
pub async fn serve_http_mtls<H, Fut, B>(
    listener: TcpListener,
    tls: Arc<arc_swap::ArcSwap<tokio_rustls::TlsAcceptor>>,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, pki::PeerPrincipal, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let max_conns = config.max_connections;
    let drain_timeout = config.drain_timeout;
    let config = Arc::new(config);
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        max_conns,
        drain_timeout,
        stopping,
        move |stream, peer, mut conn_stop| {
            let h = Arc::clone(&handler);
            let tls = Arc::clone(&tls);
            let cfg = Arc::clone(&config);
            async move {
                let acceptor = tls.load_full();
                let tls_stream = tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut conn_stop) => return,
                    res = tokio::time::timeout(cfg.header_timeout, acceptor.accept(stream)) => {
                        match res {
                            Ok(Ok(s)) => s,
                            _ => return,
                        }
                    }
                };
                let Some(cert) = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                else {
                    return;
                };
                let Ok(principal) = pki::extract_peer_principal(cert.as_ref()) else {
                    return;
                };
                let role_allowed = cfg
                    .allowed_roles
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&principal.role));

                serve_http_connection(tls_stream, &cfg, conn_stop, move |mut req| {
                    let h = Arc::clone(&h);
                    let principal = principal.clone();
                    async move {
                        if !role_allowed {
                            return reject_response(
                                StatusCode::FORBIDDEN,
                                b"unauthorized client peer role",
                            );
                        }
                        if let Err(status) = normalize_h2_authority_host(&mut req) {
                            return reject_response(status, b"invalid host or :authority");
                        }
                        req.extensions_mut().insert(peer);
                        req.extensions_mut().insert(principal.clone());
                        h(req, principal, peer).await.map(Either::Left)
                    }
                })
                .await;
            }
        },
    )
    .await
}

/// Serve hardened HTTP/2 + HTTP/1.1 over mTLS using [`Http1ServerConfig`].
#[cfg(feature = "http-mtls")]
pub async fn serve_http1_mtls<H, Fut, B>(
    listener: TcpListener,
    tls: Arc<arc_swap::ArcSwap<tokio_rustls::TlsAcceptor>>,
    config: Http1ServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, pki::PeerPrincipal, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    serve_http_mtls(
        listener,
        tls,
        HttpServerConfig::from_http1(config),
        stopping,
        handler,
    )
    .await
}
