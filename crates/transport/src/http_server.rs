//! Hardened Hyper HTTP/1.1 server connection builder defaults and graceful-stop helper.

use hyper::server::conn::http1;
use hyper_util::rt::TokioTimer;
use std::time::Duration;
use tokio::sync::watch;

/// Default maximum HTTP/1.1 header read timeout before closing a slowloris connection.
pub const DEFAULT_HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum HTTP/1.1 read buffer size (64 KiB), bounding per-connection header memory.
pub const DEFAULT_HTTP1_MAX_BUF_SIZE: usize = 64 * 1024;

/// Default maximum number of HTTP/1.1 headers accepted per request.
pub const DEFAULT_HTTP1_MAX_HEADERS: usize = 64;

/// Compact HTTP/1.1 read buffer cap (16 KiB) for control-plane and JSON API listeners.
pub const COMPACT_HTTP1_MAX_BUF_SIZE: usize = 16 * 1024;

/// Compact HTTP/1.1 header count cap (32) for control-plane and JSON API listeners.
pub const COMPACT_HTTP1_MAX_HEADERS: usize = 32;

/// Return a hardened [`http1::Builder`] pre-configured with [`TokioTimer`],
/// [`DEFAULT_HTTP1_HEADER_READ_TIMEOUT`], [`DEFAULT_HTTP1_MAX_BUF_SIZE`],
/// `max_header_size(DEFAULT_HTTP1_MAX_BUF_SIZE)`, and [`DEFAULT_HTTP1_MAX_HEADERS`].
///
/// Callers may further customize `keep_alive`, `header_read_timeout`, `max_buf_size`,
/// `max_header_size`, or `max_headers` on the returned builder.
pub fn hardened_http1_builder() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(DEFAULT_HTTP1_HEADER_READ_TIMEOUT)
        .max_buf_size(DEFAULT_HTTP1_MAX_BUF_SIZE)
        .max_header_size(DEFAULT_HTTP1_MAX_BUF_SIZE)
        .max_headers(DEFAULT_HTTP1_MAX_HEADERS);
    builder
}

/// Return a hardened [`http1::Builder`] tuned for single-request control-plane/API
/// listeners (`keep_alive(false)`, 16 KiB buffer & header cap, 32 header cap, 10s header timeout).
pub fn hardened_http1_api_builder() -> http1::Builder {
    let mut builder = hardened_http1_builder();
    builder
        .keep_alive(false)
        .max_buf_size(COMPACT_HTTP1_MAX_BUF_SIZE)
        .max_header_size(COMPACT_HTTP1_MAX_BUF_SIZE)
        .max_headers(COMPACT_HTTP1_MAX_HEADERS);
    builder
}

/// Wait until a graceful-shutdown `watch` channel transitions to `true` (or its sender drops).
pub async fn wait_for_shutdown_signal(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow_and_update() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn ok_service(_req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
        Ok(Response::new(Full::new(Bytes::from_static(b"ok"))))
    }

    #[tokio::test]
    async fn hardened_builder_enforces_header_count_and_buffer_caps() {
        // Excess headers rejected under compact API builder (>32 headers).
        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            hardened_http1_api_builder()
                .serve_connection(TokioIo::new(server_io), service_fn(ok_service))
                .await
        });
        let mut req = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..40 {
            req.push_str(&format!("X-H-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        let _ = client_io.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = client_io.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 431"),
            "expected 431 for >32 headers, got: {resp_str}"
        );
        let _ = server.await;

        // Oversized header block rejected under compact API builder (>16 KiB).
        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            hardened_http1_api_builder()
                .serve_connection(TokioIo::new(server_io), service_fn(ok_service))
                .await
        });
        let big_val = "a".repeat(COMPACT_HTTP1_MAX_BUF_SIZE + 1024);
        let req = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Big: {big_val}\r\n\r\n");
        let _ = client_io.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = client_io.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 431"),
            "expected 431 for oversized headers, got: {resp_str}"
        );
        let _ = server.await;
    }

    #[tokio::test]
    async fn hardened_builder_preconfigures_timer_for_header_read_timeout() {
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        let mut builder = hardened_http1_builder();
        builder.header_read_timeout(Duration::from_millis(50));
        let server = tokio::spawn(async move {
            builder
                .serve_connection(TokioIo::new(server_io), service_fn(ok_service))
                .await
        });
        // Send incomplete headers and stall (slowloris).
        let _ = client_io.write_all(b"GET / HTTP/1.1\r\nHost: slow").await;
        let outcome = tokio::time::timeout(Duration::from_secs(2), server).await;
        assert!(outcome.is_ok(), "header_read_timeout failed to fire");
    }

    #[tokio::test]
    async fn wait_for_shutdown_signal_handles_immediate_transition_and_drop() {
        let (tx, mut rx) = watch::channel(true);
        wait_for_shutdown_signal(&mut rx).await;
        drop(tx);

        let (tx, mut rx) = watch::channel(false);
        let waiter = tokio::spawn(async move {
            wait_for_shutdown_signal(&mut rx).await;
        });
        let _ = tx.send(true);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .is_ok()
        );

        let (tx, mut rx) = watch::channel(false);
        let waiter = tokio::spawn(async move {
            wait_for_shutdown_signal(&mut rx).await;
        });
        drop(tx);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .is_ok()
        );
    }
}
