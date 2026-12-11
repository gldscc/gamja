//! Plain-text HTTP/1.1 `:8080` probe and Prometheus metrics server (`/healthz`, `/readyz`, `/metrics`).

use crate::metrics::OperatorMetrics;
use bytes::Bytes;
use gateway_kit::http::{HttpServerConfig, serve_api_http};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::metrics::PROMETHEUS_CONTENT_TYPE;

const MAX_PROBE_CONNECTIONS: usize = 32;
const PROBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Handle to the running `:8080` operator probe/metrics HTTP server.
pub struct OperatorHttpServer {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl OperatorHttpServer {
    pub async fn start(bind: SocketAddr, metrics: Arc<OperatorMetrics>) -> Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let (stop, stopping) = watch::channel(false);
        let cfg = HttpServerConfig::api(
            MAX_PROBE_CONNECTIONS,
            PROBE_REQUEST_TIMEOUT,
            PROBE_DRAIN_TIMEOUT,
        );
        let task = tokio::spawn(serve_api_http(
            listener,
            None,
            cfg,
            stopping,
            move |req, _| {
                let metrics = metrics.clone();
                async move { handle_request(req, &metrics) }
            },
        ));
        Ok(Self { addr, stop, task })
    }

    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

fn handle_request<B>(req: Request<B>, metrics: &OperatorMetrics) -> Response<Full<Bytes>> {
    let is_head = req.method() == Method::HEAD;
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return text_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "method not allowed\n",
            is_head,
        );
    }
    match req.uri().path() {
        "/healthz" | "/livez" => {
            text_response(StatusCode::OK, "text/plain; charset=utf-8", "ok\n", is_head)
        }
        "/readyz" => {
            if metrics.is_ready() {
                text_response(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    "ready\n",
                    is_head,
                )
            } else {
                text_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain; charset=utf-8",
                    "not ready\n",
                    is_head,
                )
            }
        }
        "/metrics" => {
            let body = metrics.render_prometheus();
            text_response(StatusCode::OK, PROMETHEUS_CONTENT_TYPE, body, is_head)
        }
        _ => text_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "not found\n",
            is_head,
        ),
    }
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
    head_only: bool,
) -> Response<Full<Bytes>> {
    let payload = if head_only { Bytes::new() } else { body.into() };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(payload))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
