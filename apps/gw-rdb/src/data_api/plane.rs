//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and RDS Data API `429 ThrottlingException`
//! responses for `gamja-gw-rdb` (`:8086`).

use super::error::{DataApiError, to_http_error};
use bytes::Bytes;
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::Response;
use http_body_util::Full;

/// Classify an RDS Data API HTTP path into [`PlaneClass::Control`] (transaction control)
/// or [`PlaneClass::Data`] (statement execution and unknown paths).
#[must_use]
pub(crate) fn classify_data_api_plane(path: &str) -> PlaneClass {
    match path {
        "/BeginTransaction" | "/CommitTransaction" | "/RollbackTransaction" => PlaneClass::Control,
        _ => PlaneClass::default_unclassified(),
    }
}

/// Select credential verification freshness for an RDS Data API path:
/// `/CommitTransaction` and `/RollbackTransaction` use
/// [`VerificationFreshness::LiveControlPlane`], while `/BeginTransaction`,
/// `/Execute`, and `/BatchExecute` remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) fn freshness_for_data_api_path(path: &str) -> VerificationFreshness {
    match path {
        "/CommitTransaction" | "/RollbackTransaction" => VerificationFreshness::LiveControlPlane,
        _ => VerificationFreshness::CachedDataPlane,
    }
}

/// Convert a [`PlaneRejection`] into a `429 ThrottlingException` [`DataApiError`].
pub(crate) fn data_api_plane_error(rej: PlaneRejection) -> DataApiError {
    DataApiError::throttled(rej.to_string(), rej.retry_after_secs)
}

/// Build an RDS Data API `429 Too Many Requests` (`ThrottlingException`) response
/// with `x-amzn-errortype: ThrottlingException` and `Retry-After`.
pub(crate) fn plane_rejection_response(rej: PlaneRejection, req_id: &str) -> Response<Full<Bytes>> {
    to_http_error(&data_api_plane_error(rej), req_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_kit::plane::{AdmissionPlane, RejectionReason};
    use http::{StatusCode, header};

    #[test]
    fn rdb_data_api_plane_classification_and_freshness() {
        assert_eq!(
            classify_data_api_plane("/BeginTransaction"),
            PlaneClass::Control
        );
        assert_eq!(
            freshness_for_data_api_path("/BeginTransaction"),
            VerificationFreshness::CachedDataPlane
        );
        for path in ["/CommitTransaction", "/RollbackTransaction"] {
            assert_eq!(classify_data_api_plane(path), PlaneClass::Control, "{path}");
            assert_eq!(
                freshness_for_data_api_path(path),
                VerificationFreshness::LiveControlPlane,
                "{path}"
            );
        }
        for path in ["/Execute", "/BatchExecute", "/Unknown", ""] {
            assert_eq!(classify_data_api_plane(path), PlaneClass::Data, "{path}");
            assert_eq!(
                freshness_for_data_api_path(path),
                VerificationFreshness::CachedDataPlane,
                "{path}"
            );
        }
    }

    #[test]
    fn rdb_plane_rejection_emits_429_throttling_exception_with_retry_after() {
        let rej = PlaneRejection {
            plane: AdmissionPlane::PreAuth,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 5,
        };
        let resp = plane_rejection_response(rej, "req-rdb");
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("ThrottlingException")
        );
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        assert_eq!(
            resp.headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some("req-rdb")
        );
    }
}
