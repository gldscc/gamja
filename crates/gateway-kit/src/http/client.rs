//! Single cluster peer HTTP client: HTTP/2 (`h2`) preferred with `http/1.1` fallback over the
//! hot-reloadable [`ClusterTlsSlot`] connector. Every new connection reads the current leaf/CA
//! generation, so rotated leaves are presented without rebuilding the client. Without a slot
//! only loopback `http://` endpoints are accepted (in-process tests); there is no plaintext
//! fallback for clustered peers.

use super::{ClusterTlsSlot, Http2Tuning};
use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use model::{Error, Result};
use std::{
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::client::TlsStream;
use transport::http_client::{HttpRequest, HttpResponse};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Resource bounds for [`ClusterHttpClient`].
#[derive(Clone, Copy, Debug)]
pub struct ClusterHttpClientConfig {
    /// TCP connect + TLS handshake deadline per new connection.
    pub connect_timeout: Duration,
    /// End-to-end deadline per request, including reading the bounded response body.
    pub request_timeout: Duration,
    /// Maximum buffered response body size; larger bodies fail with `ResourceExhausted`.
    pub max_response_bytes: usize,
    /// Maximum idle pooled connections kept per peer origin.
    pub max_idle_per_host: usize,
    /// Idle pooled connection lifetime.
    pub idle_timeout: Duration,
}

impl Default for ClusterHttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            max_response_bytes: 8 * 1024 * 1024,
            max_idle_per_host: 8,
            idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Cluster peer HTTP client owning the shared hyper pool (see module docs).
#[derive(Clone)]
pub struct ClusterHttpClient {
    inner: Client<ClusterConnector, Full<Bytes>>,
    mtls: bool,
    request_timeout: Duration,
    max_response_bytes: usize,
}

impl ClusterHttpClient {
    /// The single constructor for cluster peer HTTP clients.
    pub fn new(tls: Option<ClusterTlsSlot>, cfg: ClusterHttpClientConfig) -> Self {
        let tuning = Http2Tuning::api();
        let mtls = tls.is_some();
        let connector = ClusterConnector {
            tls,
            connect_timeout: cfg.connect_timeout,
        };
        let inner = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(cfg.idle_timeout)
            .pool_max_idle_per_host(cfg.max_idle_per_host)
            .http1_max_buf_size(tuning.max_header_list_size as usize)
            .http2_initial_stream_window_size(tuning.initial_stream_window_size)
            .http2_initial_connection_window_size(tuning.initial_connection_window_size)
            .http2_max_frame_size(tuning.max_frame_size)
            .http2_max_header_list_size(tuning.max_header_list_size)
            .http2_keep_alive_interval(tuning.keep_alive_interval)
            .http2_keep_alive_timeout(tuning.keep_alive_timeout)
            .build(connector);
        Self {
            inner,
            mtls,
            request_timeout: cfg.request_timeout,
            max_response_bytes: cfg.max_response_bytes,
        }
    }

    /// Whether this client dials peers over cluster mTLS.
    pub fn is_mtls(&self) -> bool {
        self.mtls
    }

    /// Fail-closed endpoint policy: `https://` only with cluster mTLS, loopback `http://` only
    /// without it. Call at startup on every configured peer endpoint.
    pub fn check_endpoint(&self, uri: &Uri) -> Result<()> {
        check_endpoint(self.mtls, uri)
    }

    /// Send one request and buffer the bounded response body.
    pub async fn send(&self, req: Request<Full<Bytes>>) -> Result<Response<Bytes>> {
        self.send_bounded(req, self.request_timeout, self.max_response_bytes)
            .await
    }

    /// Send an already SigV4-signed [`HttpRequest`]: the signed `host` must equal the URL
    /// authority (sent as HTTP/2 `:authority`); per-request timeout and response cap can only
    /// tighten the client bounds.
    pub async fn send_signed(&self, req: HttpRequest) -> Result<HttpResponse> {
        let timeout = req
            .timeout
            .map_or(self.request_timeout, |t| t.min(self.request_timeout));
        let max = req
            .max_response_bytes
            .map_or(self.max_response_bytes, |m| m.min(self.max_response_bytes));
        let mut headers = req.headers;
        headers.remove(http::header::HOST);
        let mut builder = Request::builder().method(req.method).uri(req.url.as_str());
        if let Some(h) = builder.headers_mut() {
            *h = headers;
        }
        let request = builder
            .body(Full::new(req.body))
            .map_err(|_| Error::InvalidArgument("invalid cluster peer request".into()))?;
        let (parts, body) = self.send_bounded(request, timeout, max).await?.into_parts();
        Ok(HttpResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    async fn send_bounded(
        &self,
        req: Request<Full<Bytes>>,
        timeout: Duration,
        max: usize,
    ) -> Result<Response<Bytes>> {
        self.check_endpoint(req.uri())?;
        let fut = async {
            let resp = self.inner.request(req).await.map_err(Error::backend)?;
            let (parts, body) = resp.into_parts();
            let body = Limited::new(body, max)
                .collect()
                .await
                .map_err(|_| {
                    Error::ResourceExhausted("cluster peer response body too large".into())
                })?
                .to_bytes();
            Ok(Response::from_parts(parts, body))
        };
        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "cluster peer request timed out",
            ))
        })?
    }
}

fn check_endpoint(mtls: bool, uri: &Uri) -> Result<()> {
    let host = uri
        .host()
        .ok_or_else(|| Error::InvalidArgument("cluster peer endpoint has no host".into()))?;
    match (uri.scheme_str(), mtls) {
        (Some("https"), true) => Ok(()),
        (Some("http"), false) if is_loopback(host) => Ok(()),
        (Some("https"), false) => Err(Error::InvalidArgument(
            "https cluster peer endpoint requires cluster mTLS".into(),
        )),
        _ => Err(Error::InvalidArgument(
            "cluster peer endpoint must be https over cluster mTLS (plaintext is loopback-only)"
                .into(),
        )),
    }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[derive(Clone)]
struct ClusterConnector {
    tls: Option<ClusterTlsSlot>,
    connect_timeout: Duration,
}

impl tower::Service<Uri> for ClusterConnector {
    type Response = TokioIo<PeerStream>;
    type Error = BoxError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        // Load the current leaf/CA generation for every new connection.
        let connector = self.tls.as_ref().map(|slot| slot.load().connector.clone());
        let timeout = self.connect_timeout;
        Box::pin(async move {
            check_endpoint(connector.is_some(), &uri)?;
            let host = uri.host().unwrap_or_default().to_owned();
            let default_port = if connector.is_some() { 443 } else { 80 };
            let port = uri.port_u16().unwrap_or(default_port);
            let dial = async {
                let tcp = TcpStream::connect((host.trim_matches(['[', ']']), port)).await?;
                tcp.set_nodelay(true)?;
                let stream = match connector {
                    Some(connector) => {
                        let name = pki::tls::parse_server_name(&host)?;
                        PeerStream::Tls(Box::new(connector.connect(name, tcp).await?))
                    }
                    None => PeerStream::Plain(tcp),
                };
                Ok::<_, BoxError>(TokioIo::new(stream))
            };
            tokio::time::timeout(timeout, dial)
                .await
                .map_err(|_| BoxError::from("cluster peer connect timed out"))?
        })
    }
}

enum PeerStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Connection for PeerStream {
    fn connected(&self) -> Connected {
        match self {
            Self::Plain(tcp) => tcp.connected(),
            Self::Tls(tls) => {
                let connected = tls.get_ref().0.connected();
                if tls.get_ref().1.alpn_protocol() == Some(pki::tls::ALPN_H2) {
                    connected.negotiated_h2()
                } else {
                    connected
                }
            }
        }
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
