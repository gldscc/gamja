//! HTTP/1.1 request framing, bounded response decoding, and stale-connection error classification.

use super::HttpCtrlResponse;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response,
    body::{Body as _, Incoming, SizeHint},
    header::CONTENT_LENGTH,
};
use model::{Error, Result};
use std::error::Error as StdError;

pub(super) fn build_http_request(
    method: &Method,
    path: &str,
    authority: &str,
    body: Bytes,
) -> Result<Request<Full<Bytes>>> {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", authority)
        .header("content-type", "application/json");
    if *method == Method::POST {
        builder = builder.header(CONTENT_LENGTH, body.len().to_string());
    }
    builder
        .body(Full::new(body))
        .map_err(|_| Error::InvalidArgument("invalid controller HTTP request"))
}

pub(super) async fn read_bounded_response(
    resp: Response<Incoming>,
    max_reply_bytes: usize,
) -> Result<HttpCtrlResponse> {
    let status = resp.status().as_u16();
    let leader_hint = resp
        .headers()
        .get(contracts::headers::LEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let content_length = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());

    let mut incoming = resp.into_body();
    let initial_cap =
        bounded_reply_capacity(content_length, &incoming.size_hint(), max_reply_bytes);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(frame) = incoming.frame().await {
        let frame =
            frame.map_err(|_| Error::OutcomeUnknown("controller reply interrupted".into()))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_reply_bytes {
                return Err(Error::Corruption("controller reply exceeds limit".into()));
            }
            out.extend_from_slice(&data);
        }
    }

    Ok(HttpCtrlResponse {
        status,
        leader_hint,
        body: out,
    })
}

pub(super) fn is_stale_connection_error(err: &hyper::Error) -> bool {
    err.is_closed() || err.is_incomplete_message() || err.is_canceled() || has_io_error(err)
}

fn has_io_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur = err.source();
    while let Some(source) = cur {
        if source.is::<std::io::Error>() {
            return true;
        }
        cur = source.source();
    }
    false
}

pub(super) fn bounded_reply_capacity(
    content_length: Option<usize>,
    size_hint: &SizeHint,
    max_reply_bytes: usize,
) -> usize {
    let hinted = content_length
        .or_else(|| size_hint.exact().and_then(|n| usize::try_from(n).ok()))
        .or_else(|| usize::try_from(size_hint.lower()).ok().filter(|&n| n > 0))
        .unwrap_or(0);
    hinted.min(max_reply_bytes)
}
