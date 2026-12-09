//! Bounded HTTP/2 server tuning presets, unified HTTP/2 + HTTP/1.1 `auto::Builder` factory,
//! and RFC 9113 §8.3.1 `:authority` -> `Host` header normalization for SigV4 and front-door parity.

use http::{HeaderValue, Request, StatusCode, Version, header};
use hyper_util::{
    rt::{TokioExecutor, TokioTimer},
    server::conn::auto,
};
use std::time::Duration;

/// OOM-proof HTTP/2 flow-control and frame bounds for gateway containers.
///
/// Both canonical presets ([`Self::streaming`] and [`Self::api`]) explicitly disable
/// `adaptive_window` (`false`) so per-connection and per-stream receive buffers stay
/// strictly bounded on 128–192 MiB stateless gateway pods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2Tuning {
    pub initial_stream_window_size: u32,
    pub initial_connection_window_size: u32,
    pub max_frame_size: u32,
    pub max_concurrent_streams: u32,
    pub max_header_list_size: u32,
    pub keep_alive_interval: Option<Duration>,
    pub keep_alive_timeout: Duration,
    pub adaptive_window: bool,
}

impl Http2Tuning {
    /// Bounded HTTP/2 preset for bulk streaming gateways (`gw-s3`, `gw-registry`, `gw-webdav`).
    pub const fn streaming() -> Self {
        Self {
            initial_stream_window_size: 1_048_576,
            initial_connection_window_size: 4_194_304,
            max_frame_size: 65_536,
            max_concurrent_streams: 64,
            max_header_list_size: 65_536,
            keep_alive_interval: Some(Duration::from_secs(20)),
            keep_alive_timeout: Duration::from_secs(10),
            adaptive_window: false,
        }
    }

    /// Bounded HTTP/2 preset for control/API gateways (`gw-table`, `gw-sqs`, `gw-rdb`,
    /// `gw-function`, `id-vault`, `console`, `autopilot`).
    pub const fn api() -> Self {
        Self {
            initial_stream_window_size: 262_144,
            initial_connection_window_size: 2_097_152,
            max_frame_size: 16_384,
            max_concurrent_streams: 128,
            max_header_list_size: 32_768,
            keep_alive_interval: Some(Duration::from_secs(20)),
            keep_alive_timeout: Duration::from_secs(10),
            adaptive_window: false,
        }
    }
}

impl Default for Http2Tuning {
    fn default() -> Self {
        Self::api()
    }
}

/// Construct a hardened [`auto::Builder`] serving both HTTP/2 (`h2`) and HTTP/1.1 (`http/1.1`)
/// using the exact bounded `Http2Tuning` preset and hardened HTTP/1.1 defaults.
///
/// Custom-Hyper streaming gateways (`s3`, `registry`, `gw-webdav`, `console`) reuse this SSOT
/// directly and may further customize `.http1().header_read_timeout(...)` if needed.
pub fn build_auto_http_builder(tuning: &Http2Tuning) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .keep_alive(true)
        .header_read_timeout(transport::DEFAULT_HTTP1_HEADER_READ_TIMEOUT)
        .max_buf_size(transport::DEFAULT_HTTP1_MAX_BUF_SIZE)
        .max_headers(transport::DEFAULT_HTTP1_MAX_HEADERS);
    builder
        .http2()
        .timer(TokioTimer::new())
        .adaptive_window(tuning.adaptive_window)
        .initial_stream_window_size(Some(tuning.initial_stream_window_size))
        .initial_connection_window_size(Some(tuning.initial_connection_window_size))
        .max_frame_size(Some(tuning.max_frame_size))
        .max_concurrent_streams(Some(tuning.max_concurrent_streams))
        .max_header_list_size(tuning.max_header_list_size)
        .keep_alive_interval(tuning.keep_alive_interval)
        .keep_alive_timeout(tuning.keep_alive_timeout);
    builder
}

/// RFC 9113 §8.3.1 `:authority` -> `Host` normalizer for HTTP/2 requests.
///
/// Guarantees 100% parity with HTTP/1.1 `Host`-based verifiers (SigV4, `TrustedProxy`,
/// `CsrfOriginGuard`, `s3s`, `dav-server`) while failing closed against host smuggling:
/// - No-op for non-HTTP/2 requests.
/// - Rejects duplicate `Host` headers with `400 Bad Request`.
/// - Rejects `:authority` containing deprecated userinfo (`@`) with `400 Bad Request`.
/// - If `Host` is absent and `:authority` is present, injects `Host: <authority>`.
/// - If both `Host` and `:authority` are present and differ case-insensitively,
///   rejects with `400 Bad Request`.
pub fn normalize_h2_authority_host<B>(req: &mut Request<B>) -> std::result::Result<(), StatusCode> {
    if req.version() != Version::HTTP_2 {
        return Ok(());
    }

    let mut host_values = req.headers().get_all(header::HOST).iter();
    let first_host = host_values.next();
    if host_values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let authority = req.uri().authority().map(http::uri::Authority::as_str);
    if authority.is_some_and(|a| a.is_empty() || a.contains('@')) {
        return Err(StatusCode::BAD_REQUEST);
    }

    match (first_host, authority) {
        (Some(host_val), Some(auth)) => {
            let host_str = host_val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !host_str.eq_ignore_ascii_case(auth) {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(())
        }
        (Some(host_val), None) => {
            let host_str = host_val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if host_str.is_empty() || host_str.contains('@') {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(())
        }
        (None, Some(auth)) => {
            let header_val = HeaderValue::from_str(auth).map_err(|_| StatusCode::BAD_REQUEST)?;
            req.headers_mut().insert(header::HOST, header_val);
            Ok(())
        }
        (None, None) => Ok(()),
    }
}
