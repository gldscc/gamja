//! Coarse plane/freshness classification reusing the Lambda router's canonical path
//! normalization and percent-decoded segment matcher.

use super::{
    dlq_router::GAMJA_FUNCTION_TARGET_PREFIX,
    esm_router::EVENT_SOURCE_MAPPINGS_PREFIX,
    router::{
        EVENT_INVOKE_FUNCTIONS_PREFIX, FUNCTIONS_PREFIX, TAGS_PREFIX, decode_segments,
        normalize_path,
    },
};
use http::{HeaderMap, Method};

/// Coarse route plane/freshness family using the same path normalization and segment decoding
/// as [`super::router::classify_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePlaneKind {
    Invoke,
    ControlRead,
    ControlWrite,
    Unknown,
}

/// Classify a Lambda HTTP request into its plane/freshness family via the router's canonical
/// path normalization and percent-decoded segment matcher.
#[must_use]
pub fn classify_route_plane(method: &Method, path: &str, headers: &HeaderMap) -> RoutePlaneKind {
    let path = normalize_path(path);
    if let Some(op) = headers
        .get(contracts::headers::amz::TARGET)
        .and_then(|v| v.to_str().ok())
        .and_then(|t| t.strip_prefix(GAMJA_FUNCTION_TARGET_PREFIX))
        && *method == Method::POST
        && path.is_empty()
    {
        return if op == "ListDeadLetters" {
            RoutePlaneKind::ControlRead
        } else {
            RoutePlaneKind::ControlWrite
        };
    }
    let cp_kind = if matches!(*method, Method::POST | Method::PUT | Method::DELETE) {
        RoutePlaneKind::ControlWrite
    } else {
        RoutePlaneKind::ControlRead
    };
    if let Ok(Some(segments)) = decode_segments(path, FUNCTIONS_PREFIX) {
        return if *method == Method::POST && segments.len() == 2 && segments[1] == "invocations" {
            RoutePlaneKind::Invoke
        } else {
            cp_kind
        };
    }
    if matches!(
        decode_segments(path, EVENT_INVOKE_FUNCTIONS_PREFIX),
        Ok(Some(_))
    ) || matches!(
        decode_segments(path, EVENT_SOURCE_MAPPINGS_PREFIX),
        Ok(Some(_))
    ) || matches!(decode_segments(path, TAGS_PREFIX), Ok(Some(_)))
    {
        return cp_kind;
    }
    RoutePlaneKind::Unknown
}
