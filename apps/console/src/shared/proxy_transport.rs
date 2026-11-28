//! Shared HTTP/1.1 proxy forwarding and blocking worker execution helpers.

use super::response_helpers::{BoxBody, boxed_text, unreachable_infallible};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::{net::SocketAddr, time::Duration};
use tokio::net::TcpStream;
use transport::ControllerClient;

/// Failure mode when forwarding a buffered HTTP/1.1 request to a local or upstream target.
#[derive(Debug)]
pub(crate) enum HttpProxyFailure {
    Unavailable(&'static str),
    Timeout(&'static str),
    BodyTooLarge(&'static str),
}

impl HttpProxyFailure {
    pub(crate) fn into_core_error(self) -> Error {
        match self {
            Self::Unavailable(msg) | Self::Timeout(msg) | Self::BodyTooLarge(msg) => {
                Error::ResourceExhausted(msg.into())
            }
        }
    }
}

/// Shared HTTP/1.1 proxy and blocking-pool transport helpers for `gamja-console`.
pub(crate) struct ProxyTransport;

impl ProxyTransport {
    pub(crate) async fn run_blocking<T, F>(label: &'static str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|_| Error::ResourceExhausted(label.into()))?
    }

    pub(crate) async fn run_with_ctrl<T, F>(
        controller: Option<&ControllerClient>,
        label: &'static str,
        task: F,
    ) -> Result<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce(ControllerClient) -> Result<T> + Send + 'static,
    {
        let Some(ctrl) = controller.cloned() else {
            return Ok(None);
        };
        let res = Self::run_blocking(label, move || task(ctrl)).await?;
        Ok(Some(res))
    }

    /// Forward an incoming HTTP/1.1 request stream directly to a loopback listener.
    pub(crate) async fn forward_incoming(
        addr: SocketAddr,
        req: Request<Incoming>,
    ) -> Response<BoxBody> {
        let stream = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(_) => return boxed_text(503, "authority unavailable"),
        };
        let (mut sender, conn) =
            match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
                Ok(pair) => pair,
                Err(_) => return boxed_text(503, "authority handshake failed"),
            };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match sender.send_request(req).await {
            Ok(resp) => resp.map(|b| BoxBody::new(b.map_err(|_| unreachable_infallible()))),
            Err(_) => boxed_text(503, "authority proxy error"),
        }
    }

    /// Send a buffered HTTP/1.1 request to a target host/address with bounded timeouts and body cap.
    pub(crate) async fn send_buffered_tcp<A>(
        target: A,
        connect_timeout: Option<Duration>,
        request_timeout: Duration,
        req: Request<Full<Bytes>>,
        max_reply_bytes: usize,
    ) -> std::result::Result<(StatusCode, HeaderValue, Bytes), HttpProxyFailure>
    where
        A: tokio::net::ToSocketAddrs,
    {
        let stream = match connect_timeout {
            Some(dur) => tokio::time::timeout(dur, TcpStream::connect(target))
                .await
                .map_err(|_| HttpProxyFailure::Timeout("upstream connect timed out"))?
                .map_err(|_| HttpProxyFailure::Unavailable("upstream unavailable"))?,
            None => TcpStream::connect(target)
                .await
                .map_err(|_| HttpProxyFailure::Unavailable("authority unavailable"))?,
        };
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| HttpProxyFailure::Unavailable("authority handshake failed"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(request_timeout, sender.send_request(req))
            .await
            .map_err(|_| HttpProxyFailure::Timeout("authority request timed out"))?
            .map_err(|_| HttpProxyFailure::Unavailable("authority proxy error"))?;

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
        let collected = tokio::time::timeout(
            request_timeout,
            Limited::new(resp.into_body(), max_reply_bytes).collect(),
        )
        .await
        .map_err(|_| HttpProxyFailure::Timeout("upstream response timed out"))?
        .map_err(|_| HttpProxyFailure::BodyTooLarge("upstream reply exceeds size limit"))?
        .to_bytes();

        Ok((status, content_type, collected))
    }
}
