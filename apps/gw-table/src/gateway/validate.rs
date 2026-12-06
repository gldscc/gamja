//! HTTP request parsing, size-limit enforcement, and route/header validation for `gamja-gw-table`.

use crate::{
    error::DynamoError,
    mapper::{TableOpSpec, TargetOp},
};
use bytes::Bytes;
use http::{HeaderMap, Method};
use hyper::body::Incoming;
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
    pub(super) const fn target_spec(&self) -> &'static TableOpSpec {
        match self {
            Self::DenseQuery(_) => TableOpSpec::for_op(TargetOp::QueryVectors),
            Self::Hybrid(_) => TableOpSpec::for_op(TargetOp::HybridSearch),
            Self::MultiVec(_) => TableOpSpec::for_op(TargetOp::MultiVectorSearch),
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
    transport::read_bounded_body(body, max_body_bytes)
        .await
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
        .get(contracts::headers::amz::TARGET)
        .and_then(|v| v.to_str().ok())
        .map(Arc::from)
        .ok_or_else(|| DynamoError::validation("missing X-Amz-Target header"))
}
