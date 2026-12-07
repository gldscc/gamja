//! HTTP request parsing, size-limit enforcement, and route/header validation for `gamja-gw-table`.

use crate::error::DynamoError;
use bytes::Bytes;
use http::{HeaderMap, Method};
use hyper::body::Incoming;
use std::sync::Arc;

/// Parsed HTTP endpoint route supported by `gamja-gw-table` (`POST /` AWS Target JSON only).
pub(super) enum RouteKind {
    DynamoPost,
}

/// Collect a request body bounded by `max_body_bytes` into a zero-copy `Bytes` buffer.
pub(super) async fn collect_limited_body(
    body: Incoming,
    max_body_bytes: usize,
) -> Result<Bytes, DynamoError> {
    gateway_kit::http::collect_limited_body(body, max_body_bytes)
        .await
        .map_err(|_| {
            DynamoError::validation("request body exceeds max_body_bytes or stream failed")
        })
}

/// Validate the HTTP method and match the endpoint path (`POST /` only).
pub(super) fn parse_route(method: &Method, path: &str) -> Result<RouteKind, DynamoError> {
    if *method != Method::POST {
        return Err(DynamoError::validation("only HTTP POST is supported"));
    }
    if path == "/" {
        return Ok(RouteKind::DynamoPost);
    }
    Err(DynamoError::not_found(format!(
        "unknown endpoint path '{path}'"
    )))
}

/// Extract the `X-Amz-Target` header as a shared immutable string.
pub(super) fn extract_amz_target(headers: &HeaderMap) -> Result<Arc<str>, DynamoError> {
    headers
        .get(contracts::headers::amz::TARGET)
        .and_then(|v| v.to_str().ok())
        .map(Arc::from)
        .ok_or_else(|| DynamoError::validation("missing X-Amz-Target header"))
}
