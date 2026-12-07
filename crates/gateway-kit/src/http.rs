//! Shared bounded-body HTTP/1.1 request reader and graceful-drain Hyper listener loop
//! for stateless MSA gateways (`gw-table`, `gw-sqs`, `gw-rdb` `:8086`, `id-vault`, `autopilot`).

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::{
    body::{Body, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use model::Result;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Tuning parameters for [`serve_http1`] and [`serve_http1_mtls`].
#[derive(Clone, Copy, Debug)]
pub struct Http1ServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
}

/// Collect a request body bounded by `max_bytes` into a zero-copy [`Bytes`] buffer.
pub async fn collect_limited_body(body: Incoming, max_bytes: usize) -> Result<Bytes> {
    transport::read_bounded_body(body, max_bytes).await
}

async fn serve_http1_connection<I, F, Fut, B>(
    stream: I,
    config: Http1ServerConfig,
    mut conn_stop: watch::Receiver<bool>,
    make_resp: F,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let mut builder = transport::hardened_http1_builder();
    builder
        .keep_alive(true)
        .header_read_timeout(config.header_timeout);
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
    config: Http1ServerConfig,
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
    let max_conns = config.max_connections.max(1);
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

    let _ = tokio::time::timeout(config.drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

/// Serve hardened HTTP/1.1 connections with bounded concurrency, peer [`SocketAddr`] injection
/// into request extensions, and graceful shutdown drain bounded by `config.drain_timeout`.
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
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        config,
        stopping,
        move |stream, peer, conn_stop| {
            let h = Arc::clone(&handler);
            async move {
                let peer_addr = Some(peer);
                serve_http1_connection(stream, config, conn_stop, move |mut req| {
                    req.extensions_mut().insert(peer);
                    h(req, peer_addr)
                })
                .await;
            }
        },
    )
    .await
}

/// Serve hardened HTTP/1.1-over-mTLS connections with hot-reloadable [`tokio_rustls::TlsAcceptor`],
/// fail-closed SPIFFE [`pki::PeerPrincipal`] extraction from the verified client leaf certificate,
/// bounded concurrency, and graceful shutdown drain.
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
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        config,
        stopping,
        move |stream, peer, mut conn_stop| {
            let h = Arc::clone(&handler);
            let tls = Arc::clone(&tls);
            async move {
                let acceptor = tls.load_full();
                let tls_stream = tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut conn_stop) => return,
                    res = tokio::time::timeout(config.header_timeout, acceptor.accept(stream)) => {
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
                serve_http1_connection(tls_stream, config, conn_stop, move |mut req| {
                    req.extensions_mut().insert(peer);
                    req.extensions_mut().insert(principal.clone());
                    h(req, principal.clone(), peer)
                })
                .await;
            }
        },
    )
    .await
}
