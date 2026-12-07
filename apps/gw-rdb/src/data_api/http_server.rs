//! HTTP/1.1 listener and bounded body collection for `:8086` AWS RDS Data API.

use super::{RdsDataApiApp, error::DataApiError};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Result;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};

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
    mut body: Incoming,
    max_bytes: usize,
) -> std::result::Result<Bytes, DataApiError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame =
            frame_res.map_err(|_| DataApiError::bad_request("failed to read HTTP request body"))?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(DataApiError::bad_request(
                    "request body exceeds maximum gateway limit",
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(out))
}

/// Serve `:8086` HTTP/1.1 RDS Data API connections until `stopping` fires.
pub async fn serve_data_api(
    listener: TcpListener,
    app: Arc<RdsDataApiApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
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
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let app_clone = Arc::clone(&app);
                let mut conn_stop = stopping.clone();
                let peer_addr = stream.peer_addr().ok();
                conns.spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let mut builder = transport::hardened_http1_builder();
                    builder
                        .keep_alive(true)
                        .header_read_timeout(header_timeout);
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        if let Some(addr) = peer_addr {
                            req.extensions_mut().insert(addr);
                        }
                        let app = Arc::clone(&app_clone);
                        async move { Ok::<_, std::convert::Infallible>(app.handle_http(req).await) }
                    });
                    let conn = builder.serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
                        }
                    }
                });
            }
        }
    }
    while conns.join_next().await.is_some() {}
    Ok(())
}
