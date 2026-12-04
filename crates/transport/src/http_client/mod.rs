//! Unified lightweight `hyper` + `rustls` HTTP/1.1 client SSOT.

mod pool;
mod wire;

pub use bytes::Bytes;
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
pub use wire::{ParsedUrl, parse_http_url};
pub(crate) use wire::{is_tls_auth_alert, is_tls_peer_rejection, tls_handshake_error};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::Request;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper::client::conn::TrySendError;
use model::Error;
use pool::ConnectionPool;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fmt,
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use wire::{
    build_hyper_request, is_stale_connection_error, read_bounded_response, response_from_parts,
};

const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Future returned by [`HostResolver::resolve`].
pub type ResolveFuture<'a> = Pin<
    Box<dyn Future<Output = std::result::Result<Vec<SocketAddr>, HttpClientError>> + Send + 'a>,
>;

/// Optional DNS/address resolution hook (e.g. for SSRF IP verification and pinning).
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16, is_https: bool) -> ResolveFuture<'a>;
}

/// TLS verification strategy used by [`HttpClient`].
#[derive(Clone, Default)]
pub enum TlsMode {
    /// Public Mozilla WebPKI roots via `pki::client_tls_webpki()`.
    #[default]
    WebPki,
    /// Caller-supplied `rustls::ClientConfig` (custom CA PEM, custom verifier, or mTLS).
    Custom(Arc<rustls::ClientConfig>),
    /// Plaintext HTTP only (`https://` URLs are rejected).
    PlaintextOnly,
}

/// Configuration for [`HttpClient`].
#[derive(Clone)]
pub struct HttpClientConfig {
    pub tls: TlsMode,
    pub https_only: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub pool_max_idle_per_host: usize,
    pub pool_max_targets: usize,
    pub max_header_bytes: usize,
    pub max_response_bytes: usize,
    pub resolver: Option<Arc<dyn HostResolver>>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            tls: TlsMode::WebPki,
            https_only: false,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            pool_idle_timeout: Duration::from_secs(30),
            pool_max_idle_per_host: 8,
            pool_max_targets: 64,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            resolver: None,
        }
    }
}

/// Typed error produced by [`HttpClient`] operations.
///
/// Every variant states whether the request may have reached the peer; see
/// [`HttpClientError::maybe_delivered`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpClientError {
    /// The request was rejected locally before anything was sent.
    InvalidRequest(String),
    /// The URL was rejected locally before anything was sent.
    InvalidUrl(&'static str),
    /// The TLS handshake failed for a reason other than peer authentication;
    /// no request byte was sent.
    Tls(String),
    /// TLS peer authentication failed: the server certificate was rejected
    /// locally, or the server rejected the client certificate. No request
    /// byte was sent.
    Untrusted(String),
    /// The request was never written: name resolution, TCP connect, HTTP
    /// handshake, the connect deadline, or the client runtime failed first.
    Connect(String),
    /// The deadline expired after the request may have been written.
    Timeout,
    /// The response exceeded the configured bound; the peer received and
    /// answered the request.
    BodyTooLarge(usize),
    /// The exchange failed after the request may have been written.
    Transport(String),
}

impl HttpClientError {
    /// Whether the peer may have received (and acted on) the request.
    ///
    /// `false` is a guarantee that nothing was sent, so any request may be
    /// retried. `true` means a non-idempotent request must not be replayed
    /// without an idempotency key.
    pub const fn maybe_delivered(&self) -> bool {
        match self {
            Self::InvalidRequest(_)
            | Self::InvalidUrl(_)
            | Self::Tls(_)
            | Self::Untrusted(_)
            | Self::Connect(_) => false,
            Self::Timeout | Self::BodyTooLarge(_) | Self::Transport(_) => true,
        }
    }
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid HTTP request: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid HTTP URL: {msg}"),
            Self::Tls(msg) => write!(f, "HTTP TLS error: {msg}"),
            Self::Untrusted(msg) => write!(f, "HTTP TLS peer authentication failed: {msg}"),
            Self::Connect(msg) => write!(f, "HTTP connect error: {msg}"),
            Self::Timeout => f.write_str("HTTP request timed out"),
            Self::BodyTooLarge(limit) => write!(f, "HTTP response exceeds {limit} byte limit"),
            Self::Transport(msg) => write!(f, "HTTP transport error: {msg}"),
        }
    }
}

impl std::error::Error for HttpClientError {}

/// Single authority mapping outbound HTTP client failures onto [`Error`] kinds.
///
/// The mapping follows [`HttpClientError::maybe_delivered`]: failures raised
/// before anything was sent are definite (`InvalidArgument`, `Unauthorized`,
/// `Backend`), while a timeout or transport fault after the request may have
/// been written is `OutcomeUnknown`. An oversized reply is a local limit
/// (`ResourceExhausted`); callers replaying requests must consult
/// `maybe_delivered` rather than the kind.
impl From<HttpClientError> for Error {
    fn from(err: HttpClientError) -> Self {
        match err {
            HttpClientError::InvalidRequest(_) | HttpClientError::InvalidUrl(_) => {
                Error::InvalidArgument(err.to_string().into())
            }
            HttpClientError::Untrusted(_) => Error::Unauthorized,
            HttpClientError::BodyTooLarge(_) => Error::ResourceExhausted(err.to_string().into()),
            HttpClientError::Timeout => Error::OutcomeUnknown("HTTP request timed out".into()),
            HttpClientError::Transport(_) => Error::OutcomeUnknown(err.to_string().into()),
            HttpClientError::Tls(msg) | HttpClientError::Connect(msg) => {
                Error::backend_message(msg)
            }
        }
    }
}

/// Outbound HTTP/1.1 request descriptor.
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub timeout: Option<Duration>,
    pub max_response_bytes: Option<usize>,
}

impl HttpRequest {
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            timeout: None,
            max_response_bytes: None,
        }
    }

    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self::new(Method::POST, url)
    }

    pub fn header(mut self, name: &str, value: &str) -> std::result::Result<Self, HttpClientError> {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| HttpClientError::InvalidRequest("invalid header name".into()))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|_| HttpClientError::InvalidRequest("invalid header value".into()))?;
        self.headers.insert(header_name, header_value);
        Ok(self)
    }

    pub fn header_value(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn bearer_auth(self, token: &str) -> std::result::Result<Self, HttpClientError> {
        self.header(AUTHORIZATION.as_str(), &format!("Bearer {token}"))
    }

    pub fn basic_auth(
        self,
        user: &str,
        password: Option<&str>,
    ) -> std::result::Result<Self, HttpClientError> {
        let raw = match password {
            Some(pass) => format!("{user}:{pass}"),
            None => format!("{user}:"),
        };
        self.header(
            AUTHORIZATION.as_str(),
            &format!("Basic {}", STANDARD.encode(raw.as_bytes())),
        )
    }

    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json<T: Serialize>(mut self, payload: &T) -> std::result::Result<Self, HttpClientError> {
        let encoded = serde_json::to_vec(payload)
            .map_err(|e| HttpClientError::InvalidRequest(e.to_string()))?;
        if !self.headers.contains_key(CONTENT_TYPE) {
            self.headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        self.body = Bytes::from(encoded);
        Ok(self)
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = Some(limit);
        self
    }
}

/// Buffered HTTP/1.1 response.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl HttpResponse {
    pub fn json<T: DeserializeOwned>(&self) -> std::result::Result<T, HttpClientError> {
        serde_json::from_slice(&self.body)
            .map_err(|e| HttpClientError::Transport(format!("invalid JSON response: {e}")))
    }

    pub fn text(&self) -> std::result::Result<&str, HttpClientError> {
        std::str::from_utf8(&self.body)
            .map_err(|e| HttpClientError::Transport(format!("non-UTF-8 response body: {e}")))
    }
}

/// Synchronous `std::io::Read` handle over a streaming HTTP/1.1 response body (e.g. SSE).
pub struct HttpBlockingStream {
    pub status: StatusCode,
    pub headers: HeaderMap,
    rx: mpsc::Receiver<std::result::Result<Bytes, io::Error>>,
    current: Bytes,
    pos: usize,
    ended: bool,
}

impl Read for HttpBlockingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.ended {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) if chunk.is_empty() => continue,
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Ok(Err(err)) => {
                    self.ended = true;
                    return Err(err);
                }
                Err(_) => {
                    self.ended = true;
                    return Ok(0);
                }
            }
        }
        let n = buf.len().min(self.current.len() - self.pos);
        buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Shared, thread-safe HTTP/1.1 + TLS client backed by `hyper` and `tokio-rustls`.
#[derive(Clone)]
pub struct HttpClient {
    https_only: bool,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
    pool: ConnectionPool,
}

impl HttpClient {
    /// Construct an [`HttpClient`] from `config`.
    pub fn new(config: HttpClientConfig) -> model::Result<Self> {
        let pool = ConnectionPool::new(&config)?;
        Ok(Self {
            https_only: config.https_only,
            connect_timeout: config.connect_timeout,
            request_timeout: config.request_timeout,
            max_response_bytes: config.max_response_bytes,
            pool,
        })
    }

    /// Execute `req` asynchronously with bounded response collection.
    ///
    /// A reused keep-alive connection that fails is retried once on a fresh
    /// connection only when the request may safely be resent after a reuse failure.
    pub async fn send(
        &self,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let timeout = req.timeout.unwrap_or(self.request_timeout);
        let max_bytes = req.max_response_bytes.unwrap_or(self.max_response_bytes);
        let parsed = self.parse_and_validate_url(&req.url)?;
        let phase = SendPhase::default();

        match tokio::time::timeout(timeout, self.send_inner(&parsed, &req, max_bytes, &phase)).await
        {
            Ok(result) => result,
            Err(_) => Err(phase.deadline_error()),
        }
    }

    /// Execute `req` synchronously on the shared transport Tokio runtime.
    pub fn send_blocking(
        &self,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let client = self.clone();
        match crate::rpc::block_on_rpc(async move { Ok(client.send(req).await) }) {
            Ok(res) => res,
            Err(err) => Err(runtime_error(err)),
        }
    }

    /// Execute `req` synchronously on an injected Tokio runtime [`tokio::runtime::Handle`].
    pub fn send_on(
        &self,
        handle: &tokio::runtime::Handle,
        req: HttpRequest,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let client = self.clone();
        run_on_handle(handle, async move { client.send(req).await })
    }

    /// Open a streaming HTTP/1.1 response whose body chunks arrive over an [`HttpBlockingStream`].
    pub fn open_blocking_stream(
        &self,
        req: HttpRequest,
        chunk_timeout: Duration,
    ) -> std::result::Result<HttpBlockingStream, HttpClientError> {
        let parsed = self.parse_and_validate_url(&req.url)?;
        let connect_timeout = req.timeout.unwrap_or(self.connect_timeout);
        let client = self.clone();
        let rt = crate::rpc::rpc_runtime().map_err(runtime_error)?;

        let (status, headers, mut incoming) = match crate::rpc::block_on_rpc(async move {
            let phase = SendPhase::default();
            let open = async {
                let mut sender = client
                    .pool
                    .connect_fresh(&parsed, client.connect_timeout.min(connect_timeout))
                    .await?;
                let hyper_req =
                    build_hyper_request(&req.method, &parsed, &req.headers, req.body, true)?;
                phase.mark_written();
                let resp = sender
                    .try_send_request(hyper_req)
                    .await
                    .map_err(|err| phase.send_error(err))?;
                let status = resp.status();
                let headers = resp.headers().clone();
                Ok((status, headers, resp.into_body()))
            };
            Ok(tokio::time::timeout(connect_timeout, open)
                .await
                .unwrap_or_else(|_| Err(phase.deadline_error())))
        }) {
            Ok(Ok(parts)) => parts,
            Ok(Err(err)) => return Err(err),
            Err(err) => return Err(runtime_error(err)),
        };

        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(8);
        rt.spawn(async move {
            loop {
                match tokio::time::timeout(chunk_timeout, incoming.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data()
                            && tx.send(Ok(data)).is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some(Err(err))) => {
                        let _ = tx.send(Err(io::Error::other(err.to_string())));
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = tx.send(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP stream read timed out",
                        )));
                        break;
                    }
                }
            }
        });

        Ok(HttpBlockingStream {
            status,
            headers,
            rx,
            current: Bytes::new(),
            pos: 0,
            ended: false,
        })
    }

    fn parse_and_validate_url(&self, raw: &str) -> std::result::Result<ParsedUrl, HttpClientError> {
        let parsed = parse_http_url(raw)?;
        if self.https_only && !parsed.is_https {
            return Err(HttpClientError::InvalidUrl(
                "plaintext http:// is disallowed",
            ));
        }
        Ok(parsed)
    }

    async fn send_inner(
        &self,
        parsed: &ParsedUrl,
        req: &HttpRequest,
        max_bytes: usize,
        phase: &SendPhase,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let close_after = !self.pool.pooling_enabled();
        let (mut sender, reused) = self
            .pool
            .checkout_or_connect(parsed, self.connect_timeout)
            .await?;

        let build = || {
            build_hyper_request(
                &req.method,
                parsed,
                &req.headers,
                req.body.clone(),
                close_after,
            )
        };
        phase.mark_written();
        let resp = match sender.try_send_request(build()?).await {
            Ok(resp) => resp,
            Err(mut err) => {
                let unsent = err.take_message().is_some();
                let cause = err.into_error();
                if !(reused && resend_after_reuse_failure(&req.method, unsent, &cause)) {
                    return Err(phase.send_error_from(unsent, &cause));
                }
                drop(sender);
                phase.mark_unsent();
                sender = self
                    .pool
                    .connect_fresh(parsed, self.connect_timeout)
                    .await?;
                phase.mark_written();
                sender
                    .try_send_request(build()?)
                    .await
                    .map_err(|err| phase.send_error(err))?
            }
        };

        let (status, headers, body, resp_close) = read_bounded_response(resp, max_bytes).await?;
        let close_requested =
            close_after || resp_close || response_requests_close_headers(&req.headers);
        if !close_requested {
            self.pool.maybe_checkin(&parsed.origin, sender).await;
        }
        Ok(response_from_parts(status, headers, body))
    }
}

/// Tracks whether request bytes may have been handed to the connection, so
/// a deadline or send failure is classified by
/// [`HttpClientError::maybe_delivered`] correctly.
#[derive(Default)]
struct SendPhase {
    written: AtomicBool,
}

impl SendPhase {
    fn mark_written(&self) {
        self.written.store(true, Ordering::Release);
    }

    fn mark_unsent(&self) {
        self.written.store(false, Ordering::Release);
    }

    fn deadline_error(&self) -> HttpClientError {
        if self.written.load(Ordering::Acquire) {
            HttpClientError::Timeout
        } else {
            HttpClientError::Connect("deadline expired before the request was sent".into())
        }
    }

    fn send_error(&self, mut err: TrySendError<Request<Full<Bytes>>>) -> HttpClientError {
        let unsent = err.take_message().is_some();
        self.send_error_from(unsent, &err.into_error())
    }

    fn send_error_from(&self, unsent: bool, cause: &hyper::Error) -> HttpClientError {
        if unsent {
            self.mark_unsent();
            HttpClientError::Connect(format!(
                "connection closed before the request was sent: {cause}"
            ))
        } else {
            HttpClientError::Transport(cause.to_string())
        }
    }
}

/// Single authority for transparently resending a request after its reused
/// keep-alive connection failed.
///
/// A request hyper hands back was never written and is always safe to resend.
/// Otherwise the server may have received it, so per RFC 9110 section 9.2.2
/// only idempotent methods are resent, and only when the failure looks like a
/// connection the server had already closed.
fn resend_after_reuse_failure(method: &Method, unsent: bool, cause: &hyper::Error) -> bool {
    unsent || (method_is_idempotent(method) && is_stale_connection_error(cause))
}

/// Idempotent request methods per RFC 9110 section 9.2.2.
fn method_is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE | Method::PUT | Method::DELETE
    )
}

/// The shared runtime could not run the request at all, so nothing was sent.
fn runtime_error(err: Error) -> HttpClientError {
    match err {
        Error::OutcomeUnknown(_) => HttpClientError::Transport(err.to_string()),
        other => HttpClientError::Connect(other.to_string()),
    }
}

fn response_requests_close_headers(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

fn run_on_handle<F, T>(
    handle: &tokio::runtime::Handle,
    fut: F,
) -> std::result::Result<T, HttpClientError>
where
    F: Future<Output = std::result::Result<T, HttpClientError>> + Send + 'static,
    T: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Err(_) => handle.block_on(fut),
        Ok(cur) if cur.id() == handle.id() => {
            if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                Err(HttpClientError::Connect(
                    "cannot block synchronously on the current single-threaded Tokio runtime"
                        .into(),
                ))
            }
        }
        Ok(cur) => {
            #[allow(clippy::disallowed_methods)]
            let (tx, rx) = mpsc::sync_channel(1);
            handle.spawn(async move {
                let _ = tx.send(fut.await);
            });
            let recv = if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| rx.recv())
            } else {
                rx.recv()
            };
            recv.map_err(|_| HttpClientError::Transport("HTTP client task aborted".into()))?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use hyper::{Request, Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[test]
    fn http_client_errors_map_to_model_kinds_and_keep_messages() {
        use model::ErrorKind;
        let cases = [
            (
                HttpClientError::InvalidRequest("invalid header name".into()),
                ErrorKind::InvalidArgument,
                Some("invalid HTTP request: invalid header name"),
            ),
            (
                HttpClientError::InvalidUrl("HTTP URL missing host"),
                ErrorKind::InvalidArgument,
                Some("invalid HTTP URL: HTTP URL missing host"),
            ),
            (
                HttpClientError::BodyTooLarge(1024),
                ErrorKind::ResourceExhausted,
                Some("HTTP response exceeds 1024 byte limit"),
            ),
            (
                HttpClientError::Timeout,
                ErrorKind::OutcomeUnknown,
                Some("HTTP request timed out"),
            ),
        ];
        for (src, kind, msg) in cases {
            let err = Error::from(src);
            assert_eq!(err.kind(), kind);
            assert_eq!(err.message(), msg);
        }
        for src in [
            HttpClientError::Tls("handshake".into()),
            HttpClientError::Connect("handshake".into()),
        ] {
            let err = Error::from(src);
            assert_eq!(err.kind(), ErrorKind::Backend);
            assert!(err.to_string().contains("handshake"));
        }
        // A transport failure after the request was written may have been applied.
        let err = Error::from(HttpClientError::Transport("reset after write".into()));
        assert_eq!(err.kind(), ErrorKind::OutcomeUnknown);
        assert!(err.to_string().contains("reset after write"));
        assert!(matches!(
            Error::from(HttpClientError::Untrusted("unknown CA".into())),
            Error::Unauthorized
        ));
    }

    #[test]
    fn delivery_semantics_are_explicit_per_variant() {
        for definite in [
            HttpClientError::InvalidRequest("x".into()),
            HttpClientError::InvalidUrl("x"),
            HttpClientError::Tls("x".into()),
            HttpClientError::Untrusted("x".into()),
            HttpClientError::Connect("x".into()),
        ] {
            assert!(!definite.maybe_delivered(), "{definite:?}");
        }
        for ambiguous in [
            HttpClientError::Timeout,
            HttpClientError::BodyTooLarge(1),
            HttpClientError::Transport("x".into()),
        ] {
            assert!(ambiguous.maybe_delivered(), "{ambiguous:?}");
            assert!(
                !matches!(Error::from(ambiguous.clone()), Error::Backend(_)),
                "{ambiguous:?} must not look like a definite server fault"
            );
        }
    }

    #[test]
    fn reused_connection_resend_policy_follows_rfc_9110_idempotency() {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::OPTIONS,
            Method::TRACE,
            Method::PUT,
            Method::DELETE,
        ] {
            assert!(method_is_idempotent(&method), "{method}");
        }
        for method in [Method::POST, Method::PATCH, Method::CONNECT] {
            assert!(!method_is_idempotent(&method), "{method}");
        }
    }

    #[test]
    fn parse_http_url_handles_ipv4_ipv6_ports_and_rejects_invalid() {
        let p1 = parse_http_url("http://127.0.0.1:8080/v1/ask?q=1").unwrap();
        assert!(!p1.is_https);
        assert_eq!(p1.host, "127.0.0.1");
        assert_eq!(p1.port, 8080);
        assert_eq!(p1.authority, "127.0.0.1:8080");
        assert_eq!(p1.origin, "http://127.0.0.1:8080");
        assert_eq!(p1.path_and_query, "/v1/ask?q=1");

        let p2 = parse_http_url("https://[::1]:7443/api").unwrap();
        assert!(p2.is_https);
        assert_eq!(p2.host, "::1");
        assert_eq!(p2.port, 7443);
        assert_eq!(p2.authority, "[::1]:7443");

        let p3 = parse_http_url("https://openrouter.ai/api/v1/chat/completions").unwrap();
        assert!(p3.is_https);
        assert_eq!(p3.host, "openrouter.ai");
        assert_eq!(p3.port, 443);
        assert_eq!(p3.authority, "openrouter.ai");

        assert!(parse_http_url("ftp://example.com").is_err());
        assert!(parse_http_url("http://user:pass@example.com/").is_err());
        assert!(parse_http_url("http://example.com/#frag").is_err());
    }

    #[tokio::test]
    async fn client_pools_reuses_and_enforces_body_bounds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let acc_s = Arc::clone(&accepts);
        let srv = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                acc_s.fetch_add(1, Ordering::SeqCst);
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let close = req.uri().path() == "/close";
                    let big = req.uri().path() == "/big";
                    let body = if big {
                        Bytes::from(vec![b'x'; 2048])
                    } else {
                        req.into_body().collect().await.unwrap().to_bytes()
                    };
                    let mut resp = Response::new(Full::new(body));
                    if close {
                        resp.headers_mut()
                            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                });
                tokio::spawn(async move {
                    let _ = crate::http_server::hardened_http1_builder()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::PlaintextOnly,
            max_response_bytes: 1024,
            ..HttpClientConfig::default()
        })
        .unwrap();
        let base = format!("http://{addr}");

        let r1 = client
            .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"one")))
            .await
            .unwrap();
        let r2 = client
            .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"two")))
            .await
            .unwrap();
        assert_eq!(r1.body.as_ref(), b"one");
        assert_eq!(r2.body.as_ref(), b"two");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let r3 = client
            .send(HttpRequest::post(format!("{base}/close")).body(Bytes::from_static(b"three")))
            .await
            .unwrap();
        assert_eq!(r3.body.as_ref(), b"three");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let r4 = client
            .send(HttpRequest::post(format!("{base}/echo")).body(Bytes::from_static(b"four")))
            .await
            .unwrap();
        assert_eq!(r4.body.as_ref(), b"four");
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        let err = client
            .send(HttpRequest::get(format!("{base}/big")))
            .await
            .unwrap_err();
        assert!(matches!(err, HttpClientError::BodyTooLarge(1024)));

        srv.abort();
    }
}
