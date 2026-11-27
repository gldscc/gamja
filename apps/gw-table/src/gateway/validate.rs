//! HTTP request parsing, size-limit enforcement, and route/header validation for `gamja-gw-table`.

use crate::error::DynamoError;
use bytes::Bytes;
use http::{HeaderMap, Method};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde_json::Value;
use std::sync::Arc;

/// Parsed HTTP endpoint route supported by `gamja-gw-table`.
pub(super) enum RouteKind {
    DynamoPost,
    VectorPost(RestVectorKind),
}

/// Sub-route variants under the REST vector search API.
pub(super) enum RestVectorKind {
    DenseQuery(Arc<str>),
    Hybrid(Option<Arc<str>>),
    MultiVec(Option<Arc<str>>),
}

impl RestVectorKind {
    pub(super) fn iam_action(&self) -> &'static str {
        match self {
            Self::DenseQuery(_) => "gamjavector:QueryVectors",
            Self::Hybrid(_) => "gamjavector:HybridSearch",
            Self::MultiVec(_) => "gamjavector:MultiVectorSearch",
        }
    }

    pub(super) fn path_table_name(&self) -> Option<&str> {
        match self {
            Self::DenseQuery(t) => Some(t.as_ref()),
            Self::Hybrid(t) | Self::MultiVec(t) => t.as_deref(),
        }
    }
}

/// Collect a request body bounded by `max_body_bytes` into a zero-copy `Bytes` buffer.
pub(super) async fn collect_limited_body(
    body: Incoming,
    max_body_bytes: usize,
) -> Result<Bytes, DynamoError> {
    Limited::new(body, max_body_bytes)
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .map_err(|_| {
            DynamoError::validation("request body exceeds max_body_bytes or stream failed")
        })
}

/// Validate the HTTP method and match the endpoint path.
pub(super) fn parse_route(method: &Method, path: &str) -> Result<RouteKind, DynamoError> {
    if *method != Method::POST {
        return Err(DynamoError::validation("only HTTP POST is supported"));
    }
    if path == "/" {
        return Ok(RouteKind::DynamoPost);
    }
    if let Some(kind) = parse_rest_vector_route(path) {
        return Ok(RouteKind::VectorPost(kind));
    }
    Err(DynamoError::not_found(format!(
        "unknown endpoint path '{path}'"
    )))
}

fn parse_rest_vector_route(path: &str) -> Option<RestVectorKind> {
    if path == "/v1/vector/hybrid" {
        return Some(RestVectorKind::Hybrid(None));
    }
    if path == "/v1/vector/multivec" {
        return Some(RestVectorKind::MultiVec(None));
    }
    let rest = path.strip_prefix("/v1/tables/")?;
    if let Some(table) = rest.strip_suffix("/vectors/query")
        && is_single_segment(table)
    {
        return Some(RestVectorKind::DenseQuery(Arc::from(table)));
    }
    if let Some(table) = rest.strip_suffix("/vectors/hybrid")
        && is_single_segment(table)
    {
        return Some(RestVectorKind::Hybrid(Some(Arc::from(table))));
    }
    if let Some(table) = rest.strip_suffix("/vectors/multivec")
        && is_single_segment(table)
    {
        return Some(RestVectorKind::MultiVec(Some(Arc::from(table))));
    }
    None
}

fn is_single_segment(table: &str) -> bool {
    !table.is_empty() && !table.contains('/')
}

/// Extract the `X-Amz-Target` header as a shared immutable string.
pub(super) fn extract_amz_target(headers: &HeaderMap) -> Result<Arc<str>, DynamoError> {
    headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .map(Arc::from)
        .ok_or_else(|| DynamoError::validation("missing X-Amz-Target header"))
}

/// Parse a JSON request body from raw HTTP payload bytes.
pub(super) fn parse_json_body(body_bytes: &[u8]) -> Result<Value, DynamoError> {
    serde_json::from_slice(body_bytes)
        .map_err(|_| DynamoError::validation("invalid JSON request body"))
}
