//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and DynamoDB JSON `429` throttling responses
//! for `gamja-gw-table` (`:8000`).

use crate::{
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::TargetOp,
};
use bytes::Bytes;
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::{HeaderValue, Response, header};
use http_body_util::Full;

/// Classify a DynamoDB/Vector `TargetOp` into [`PlaneClass::Control`] or [`PlaneClass::Data`].
#[must_use]
pub(crate) const fn classify_table_plane(op: TargetOp) -> PlaneClass {
    match op {
        TargetOp::CreateTable
        | TargetOp::DescribeTable
        | TargetOp::ListTables
        | TargetOp::DeleteTable
        | TargetOp::UpdateTable
        | TargetOp::CompactVectors => PlaneClass::Control,
        TargetOp::PutItem
        | TargetOp::GetItem
        | TargetOp::UpdateItem
        | TargetOp::DeleteItem
        | TargetOp::Query
        | TargetOp::Scan
        | TargetOp::BatchGetItem
        | TargetOp::BatchWriteItem
        | TargetOp::TransactGetItems
        | TargetOp::TransactWriteItems
        | TargetOp::QueryVectors
        | TargetOp::HybridSearch
        | TargetOp::MultiVectorSearch
        | TargetOp::ListStreams
        | TargetOp::DescribeStream
        | TargetOp::GetShardIterator
        | TargetOp::GetRecords => PlaneClass::Data,
    }
}

/// Select credential verification freshness for `op`: sensitive CP mutations use
/// [`VerificationFreshness::LiveControlPlane`], while read-only CP and all DP
/// operations remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) const fn freshness_for_table_op(op: TargetOp) -> VerificationFreshness {
    match op {
        TargetOp::CreateTable
        | TargetOp::DeleteTable
        | TargetOp::UpdateTable
        | TargetOp::CompactVectors => VerificationFreshness::LiveControlPlane,
        _ => VerificationFreshness::CachedDataPlane,
    }
}

/// Build an AWS DynamoDB JSON `429 Too Many Requests` (`ThrottlingException`)
/// response with `Retry-After` and `x-amzn-requestid`.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let err = DynamoError::new(DynamoErrorCode::ThrottlingException, rej.to_string());
    let mut resp = DynamoErrorMapper::to_http_response(&err, request_id);
    if let Ok(val) = HeaderValue::from_str(&rej.retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_kit::plane::{AdmissionPlane, RejectionReason};
    use http::StatusCode;

    #[test]
    fn table_plane_classification_and_freshness_cover_all_ops() {
        for op in [
            TargetOp::CreateTable,
            TargetOp::DeleteTable,
            TargetOp::UpdateTable,
            TargetOp::CompactVectors,
        ] {
            assert_eq!(classify_table_plane(op), PlaneClass::Control);
            assert_eq!(
                freshness_for_table_op(op),
                VerificationFreshness::LiveControlPlane
            );
        }
        for op in [TargetOp::DescribeTable, TargetOp::ListTables] {
            assert_eq!(classify_table_plane(op), PlaneClass::Control);
            assert_eq!(
                freshness_for_table_op(op),
                VerificationFreshness::CachedDataPlane
            );
        }
        for op in [
            TargetOp::PutItem,
            TargetOp::GetItem,
            TargetOp::UpdateItem,
            TargetOp::DeleteItem,
            TargetOp::Query,
            TargetOp::Scan,
            TargetOp::BatchGetItem,
            TargetOp::BatchWriteItem,
            TargetOp::TransactGetItems,
            TargetOp::TransactWriteItems,
            TargetOp::QueryVectors,
            TargetOp::HybridSearch,
            TargetOp::MultiVectorSearch,
            TargetOp::ListStreams,
            TargetOp::DescribeStream,
            TargetOp::GetShardIterator,
            TargetOp::GetRecords,
        ] {
            assert_eq!(classify_table_plane(op), PlaneClass::Data);
            assert_eq!(
                freshness_for_table_op(op),
                VerificationFreshness::CachedDataPlane
            );
        }
    }

    #[test]
    fn plane_rejection_emits_429_throttling_exception_with_retry_after() {
        let rej = PlaneRejection {
            plane: AdmissionPlane::PreAuth,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 2,
        };
        let resp = plane_rejection_response(rej, "req-123");
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("2")
        );
        assert_eq!(
            resp.headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some("req-123")
        );
    }
}
