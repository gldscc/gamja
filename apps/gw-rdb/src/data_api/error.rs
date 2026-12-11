//! Exact AWS `RDSDataService` REST JSON error types and HTTP status mapping.

use bytes::Bytes;
use contracts::rdb::{RdbError, RdbErrorCode};
use gateway_kit::http::{BodyCollectError, BodyReadError};
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::Full;
use serde::Serialize;

/// Canonical AWS RDS Data API error exception names (`x-amzn-errortype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataApiErrorKind {
    BadRequestException,
    AccessDeniedException,
    NotFoundException,
    StatementTimeoutException,
    DatabaseErrorException,
    InternalServerErrorException,
}

impl DataApiErrorKind {
    pub const fn aws_type(self) -> &'static str {
        match self {
            Self::BadRequestException => "BadRequestException",
            Self::AccessDeniedException => "AccessDeniedException",
            Self::NotFoundException => "NotFoundException",
            Self::StatementTimeoutException => "StatementTimeoutException",
            Self::DatabaseErrorException => "DatabaseErrorException",
            Self::InternalServerErrorException => "InternalServerErrorException",
        }
    }

    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::BadRequestException
            | Self::StatementTimeoutException
            | Self::DatabaseErrorException => StatusCode::BAD_REQUEST,
            Self::AccessDeniedException => StatusCode::FORBIDDEN,
            Self::NotFoundException => StatusCode::NOT_FOUND,
            Self::InternalServerErrorException => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Structured AWS RDS Data API error.
#[derive(Clone, Debug)]
pub struct DataApiError {
    pub kind: DataApiErrorKind,
    pub message: String,
}

impl DataApiError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            kind: DataApiErrorKind::BadRequestException,
            message: msg.into(),
        }
    }

    pub fn access_denied(msg: impl Into<String>) -> Self {
        Self {
            kind: DataApiErrorKind::AccessDeniedException,
            message: msg.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            kind: DataApiErrorKind::NotFoundException,
            message: msg.into(),
        }
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self {
            kind: DataApiErrorKind::StatementTimeoutException,
            message: msg.into(),
        }
    }

    pub fn from_rdb_error(err: RdbError) -> Self {
        let kind = match err.code {
            RdbErrorCode::InvalidPassword | RdbErrorCode::InvalidAuthorization => {
                DataApiErrorKind::AccessDeniedException
            }
            RdbErrorCode::InvalidCatalogName
            | RdbErrorCode::InvalidSchemaName
            | RdbErrorCode::UndefinedTable
            | RdbErrorCode::UndefinedColumn
            | RdbErrorCode::UndefinedObject
            | RdbErrorCode::UndefinedFunction => DataApiErrorKind::BadRequestException,
            RdbErrorCode::SyntaxError
            | RdbErrorCode::DatatypeMismatch
            | RdbErrorCode::InvalidTextRepresentation
            | RdbErrorCode::FeatureNotSupported => DataApiErrorKind::BadRequestException,
            RdbErrorCode::QueryCanceled => DataApiErrorKind::StatementTimeoutException,
            RdbErrorCode::InternalError => DataApiErrorKind::InternalServerErrorException,
            _ => DataApiErrorKind::DatabaseErrorException,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

#[derive(Serialize)]
struct AwsErrorBody<'a> {
    message: &'a str,
    #[serde(rename = "RequestId")]
    request_id: &'a str,
}

/// Render a [`DataApiError`] into an AWS REST JSON HTTP response.
pub fn to_http_error(err: &DataApiError, req_id: &str) -> Response<Full<Bytes>> {
    to_http_error_with_status(
        err.kind.status_code(),
        err.kind.aws_type(),
        &err.message,
        req_id,
    )
}

/// Render a [`BodyCollectError`] into an AWS REST JSON HTTP response with canonical status
/// (`413` oversize, `429` shared budget exhausted, `408` stalled body timeout, `400` stream error).
pub fn body_collect_error_response(err: BodyCollectError, req_id: &str) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(err.request_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let (aws_type, message) = match err {
        BodyCollectError::Read(BodyReadError::TooLarge) => (
            "BadRequestException",
            "request body exceeds maximum gateway limit",
        ),
        BodyCollectError::Read(BodyReadError::TimedOut) => {
            ("RequestTimeoutException", "request body read timed out")
        }
        BodyCollectError::Read(BodyReadError::StreamFailed) => {
            ("BadRequestException", "failed to read request body")
        }
        BodyCollectError::BudgetExhausted => (
            "TooManyRequestsException",
            "gateway in-flight request body memory budget exhausted",
        ),
    };
    to_http_error_with_status(status, aws_type, message, req_id)
}

fn to_http_error_with_status(
    status: StatusCode,
    aws_type: &'static str,
    message: &str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&AwsErrorBody {
        message,
        request_id: req_id,
    })
    .unwrap_or_else(|_| b"{\"message\":\"internal error\"}".to_vec());

    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert("x-amzn-errortype", HeaderValue::from_static(aws_type));
    if let Ok(v) = HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn access_denied_error_body_includes_request_id() {
        let req_id = contracts::RequestId::try_new().unwrap().to_string();
        let resp = to_http_error(&DataApiError::access_denied("denied"), &req_id);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some(req_id.as_str())
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["RequestId"], req_id);
    }
}
