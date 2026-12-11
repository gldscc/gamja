//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and AWS Lambda REST-JSON `429` throttling
//! responses for `gamja-gw-function` (`:8082`).

use function::{FunctionError, aws::LambdaHttpResponse};
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::{HeaderMap, HeaderValue, Method, header};

const FUNCTIONS_PREFIX: &str = "/2015-03-31/functions";
const EVENT_INVOKE_PREFIX: &str = "/2019-09-25/functions/";
const TAGS_PREFIX: &str = "/2017-03-31/tags/";
const ESM_PREFIX: &str = "/2015-03-31/event-source-mappings";
const GAMJA_TARGET_PREFIX: &str = "GamjaFunction_20260101.";

/// Classify a Lambda HTTP request into [`PlaneClass::Data`] (`Invoke` and unknown routes)
/// or [`PlaneClass::Control`] (all management CRUD/code/config/versions/aliases/policies/ESM/tags).
#[must_use]
pub(crate) fn classify_function_plane(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> PlaneClass {
    if is_invoke_route(method, path) {
        return PlaneClass::Data;
    }
    if path == FUNCTIONS_PREFIX
        || path.starts_with("/2015-03-31/functions/")
        || path == ESM_PREFIX
        || path.starts_with("/2015-03-31/event-source-mappings/")
        || path.starts_with(EVENT_INVOKE_PREFIX)
        || path.starts_with(TAGS_PREFIX)
        || (*method == Method::POST && path == "/" && is_gamja_target(headers))
    {
        return PlaneClass::Control;
    }
    PlaneClass::default_unclassified()
}

/// Select credential verification freshness: mutating `POST`/`PUT`/`DELETE` Control-Plane
/// routes use [`VerificationFreshness::LiveControlPlane`], while read-only CP and all DP
/// routes remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) fn freshness_for_function_route(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> VerificationFreshness {
    if classify_function_plane(method, path, headers) != PlaneClass::Control {
        return VerificationFreshness::CachedDataPlane;
    }
    if *method == Method::POST
        && path == "/"
        && headers
            .get(contracts::headers::amz::TARGET)
            .and_then(|v| v.to_str().ok())
            == Some("GamjaFunction_20260101.ListDeadLetters")
    {
        return VerificationFreshness::CachedDataPlane;
    }
    if matches!(*method, Method::POST | Method::PUT | Method::DELETE) {
        VerificationFreshness::LiveControlPlane
    } else {
        VerificationFreshness::CachedDataPlane
    }
}

/// Build an AWS Lambda REST-JSON `429 Too Many Requests` (`TooManyRequestsException`)
/// response with `Retry-After` and `x-amzn-requestid`.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    request_id: &str,
) -> LambdaHttpResponse {
    let mut resp =
        LambdaHttpResponse::error(&FunctionError::TooManyRequests(rej.to_string()), request_id);
    if let Ok(val) = HeaderValue::from_str(&rej.retry_after_secs.max(1).to_string()) {
        resp.headers.insert(header::RETRY_AFTER, val);
    }
    resp
}

fn is_invoke_route(method: &Method, path: &str) -> bool {
    if *method != Method::POST {
        return false;
    }
    let Some(rest) = path.strip_prefix("/2015-03-31/functions/") else {
        return false;
    };
    let Some(name) = rest.strip_suffix("/invocations") else {
        return false;
    };
    !name.is_empty() && !name.contains('/')
}

fn is_gamja_target(headers: &HeaderMap) -> bool {
    headers
        .get(contracts::headers::amz::TARGET)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with(GAMJA_TARGET_PREFIX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_kit::plane::{AdmissionPlane, RejectionReason};
    use http::StatusCode;

    #[test]
    fn function_plane_classification_and_freshness_cover_invoke_cp_and_unknown() {
        let empty = HeaderMap::new();
        assert_eq!(
            classify_function_plane(
                &Method::POST,
                "/2015-03-31/functions/my-fn/invocations",
                &empty
            ),
            PlaneClass::Data
        );
        assert_eq!(
            freshness_for_function_route(
                &Method::POST,
                "/2015-03-31/functions/my-fn/invocations",
                &empty
            ),
            VerificationFreshness::CachedDataPlane
        );

        for (method, path, expected_freshness) in [
            (
                Method::POST,
                "/2015-03-31/functions",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::DELETE,
                "/2015-03-31/functions/my-fn",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2015-03-31/functions/my-fn/code",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2015-03-31/functions/my-fn/configuration",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/versions",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/aliases",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/policy",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2019-09-25/functions/my-fn/event-invoke-config",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/event-source-mappings",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2017-03-31/tags/arn:aws:lambda:us-east-1:root:function:my-fn",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/functions",
                VerificationFreshness::CachedDataPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/functions/my-fn",
                VerificationFreshness::CachedDataPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/event-source-mappings",
                VerificationFreshness::CachedDataPlane,
            ),
        ] {
            assert_eq!(
                classify_function_plane(&method, path, &empty),
                PlaneClass::Control,
                "{method} {path}"
            );
            assert_eq!(
                freshness_for_function_route(&method, path, &empty),
                expected_freshness,
                "{method} {path}"
            );
        }

        // Unknown route fails closed into Data plane.
        assert_eq!(
            classify_function_plane(&Method::POST, "/unknown/path", &empty),
            PlaneClass::Data
        );
    }

    #[test]
    fn function_plane_rejection_emits_429_with_errortype_and_retry_after() {
        let rej = PlaneRejection {
            plane: AdmissionPlane::PreAuth,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 4,
        };
        let resp = plane_rejection_response(rej, "req-fn");
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("TooManyRequestsException")
        );
        assert_eq!(
            resp.headers
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("4")
        );
        assert_eq!(
            resp.headers
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some("req-fn")
        );
    }
}
