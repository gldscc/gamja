//! HTTP/1.1 listener and bounded body collection for `:8086` AWS RDS Data API
//! delegated to canonical [`gateway_kit::http`].

use super::{RdsDataApiApp, error::DataApiError};
use bytes::Bytes;
use gateway_kit::http::{Http1ServerConfig, serve_http1};
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use model::Result;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

pub(super) fn ok_json_response(body: Vec<u8>, req_id: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

pub(super) async fn collect_limited_body(
    body: Incoming,
    max_bytes: usize,
) -> std::result::Result<Bytes, DataApiError> {
    gateway_kit::http::collect_limited_body(body, max_bytes)
        .await
        .map_err(|_| DataApiError::bad_request("request body exceeds maximum gateway limit"))
}

/// Serve `:8086` HTTP/1.1 RDS Data API connections until `stopping` fires.
pub async fn serve_data_api(
    listener: TcpListener,
    app: Arc<RdsDataApiApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_http1(
        listener,
        Http1ServerConfig {
            max_connections,
            header_timeout,
            drain_timeout,
        },
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}
