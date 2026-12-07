//! Shared bounded-body HTTP/1.1 request reader and graceful-drain Hyper listener loop
//! for stateless MSA gateways (`gw-table`, `gw-sqs`, `gw-rdb` `:8086`, `id-vault`).

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Result;
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

/// Tuning parameters for [`serve_http1`].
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

/// Serve hardened HTTP/1.1 connections with bounded concurrency, peer [`SocketAddr`] injection
/// into request extensions, and graceful shutdown drain bounded by `config.drain_timeout`.
pub async fn serve_http1<H, Fut>(
    listener: TcpListener,
    config: Http1ServerConfig,
    mut stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = config.max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let handler = Arc::new(handler);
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
                let handler_clone = Arc::clone(&handler);
                let mut conn_stop = stopping.clone();
                let peer_addr = Some(peer);
                conns.spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let mut builder = transport::hardened_http1_builder();
                    builder
                        .keep_alive(true)
                        .header_read_timeout(config.header_timeout);
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        if let Some(addr) = peer_addr {
                            req.extensions_mut().insert(addr);
                        }
                        let h = Arc::clone(&handler_clone);
                        async move { Ok::<_, std::convert::Infallible>(h(req, peer_addr).await) }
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
