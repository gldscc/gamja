//! Centralized DynamoDB JSON 1.0 (`application/x-amz-json-1.0`) error mapper.

use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body_util::Full;
use model::Error;
use serde::Serialize;

pub const DYNAMO_JSON_CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const DYNAMO_TYPE_PREFIX: &str = "com.amazonaws.dynamodb.v20120810#";

/// Standard DynamoDB exception codes returned in `__type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamoErrorCode {
    ValidationException,
    ResourceNotFoundException,
    ResourceInUseException,
    ConditionalCheckFailedException,
    TransactionCanceledException,
    TransactionConflictException,
    IdempotentParameterMismatchException,
    ProvisionedThroughputExceededException,
    AccessDeniedException,
    UnrecognizedClientException,
    InvalidSignatureException,
    InternalServerError,
}

impl DynamoErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidationException => "ValidationException",
            Self::ResourceNotFoundException => "ResourceNotFoundException",
            Self::ResourceInUseException => "ResourceInUseException",
            Self::ConditionalCheckFailedException => "ConditionalCheckFailedException",
            Self::TransactionCanceledException => "TransactionCanceledException",
            Self::TransactionConflictException => "TransactionConflictException",
            Self::IdempotentParameterMismatchException => "IdempotentParameterMismatchException",
            Self::ProvisionedThroughputExceededException => {
                "ProvisionedThroughputExceededException"
            }
            Self::AccessDeniedException => "AccessDeniedException",
            Self::UnrecognizedClientException => "UnrecognizedClientException",
            Self::InvalidSignatureException => "InvalidSignatureException",
            Self::InternalServerError => "InternalServerError",
        }
    }

    pub fn wire_type(self) -> String {
        format!("{DYNAMO_TYPE_PREFIX}{}", self.as_str())
    }

    pub const fn http_status(self) -> StatusCode {
        match self {
            Self::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// Per-item reason inside a `TransactionCanceledException` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CancellationReason {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Structured gateway error mapped to DynamoDB JSON 1.0 wire responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamoError {
    pub code: DynamoErrorCode,
    pub message: String,
    pub cancellation_reasons: Vec<CancellationReason>,
}

impl DynamoError {
    pub fn new(code: DynamoErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            cancellation_reasons: Vec::new(),
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::ValidationException, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::ResourceNotFoundException, message)
    }

    pub fn conditional_failed(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::ConditionalCheckFailedException, message)
    }

    pub fn throughput_exceeded(message: impl Into<String>) -> Self {
        Self::new(
            DynamoErrorCode::ProvisionedThroughputExceededException,
            message,
        )
    }

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new(DynamoErrorCode::AccessDeniedException, message)
    }

    pub fn transaction_canceled(
        message: impl Into<String>,
        reasons: Vec<CancellationReason>,
    ) -> Self {
        Self {
            code: DynamoErrorCode::TransactionCanceledException,
            message: message.into(),
            cancellation_reasons: reasons,
        }
    }
}

#[derive(Serialize)]
struct ErrorWireBody<'a> {
    __type: String,
    message: &'a str,
    #[serde(rename = "CancellationReasons", skip_serializing_if = "slice_is_empty")]
    cancellation_reasons: &'a [CancellationReason],
}

fn slice_is_empty<T>(s: &&[T]) -> bool {
    s.is_empty()
}

/// Centralized mapper translating domain `model::Error` and gateway failures into HTTP responses.
pub struct DynamoErrorMapper;

impl DynamoErrorMapper {
    pub fn from_model_error(err: Error) -> DynamoError {
        match err {
            Error::InvalidArgument(msg) => DynamoError::validation(msg),
            Error::InvalidInput(msg) => DynamoError::validation(msg.as_ref()),
            Error::NotFound => DynamoError::not_found("Requested resource not found"),
            Error::Unauthorized => DynamoError::access_denied("Access denied"),
            Error::Conflict(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("already exists") {
                    DynamoError::new(DynamoErrorCode::ResourceInUseException, msg)
                } else if lower.contains("client_request_token") {
                    DynamoError::new(DynamoErrorCode::IdempotentParameterMismatchException, msg)
                } else if lower.contains("conditional") || lower.contains("check failed") {
                    DynamoError::conditional_failed(msg)
                } else if lower.contains("locked")
                    || lower.contains("tx_id")
                    || lower.contains("prepared")
                {
                    DynamoError::new(DynamoErrorCode::TransactionConflictException, msg)
                } else {
                    DynamoError::conditional_failed(msg)
                }
            }
            Error::ResourceExhausted(msg) => DynamoError::throughput_exceeded(msg),
            Error::Corruption(msg) | Error::OutcomeUnknown(msg) => {
                DynamoError::new(DynamoErrorCode::InternalServerError, msg)
            }
            Error::Io(e) => DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string()),
            Error::Backend(e) => {
                DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string())
            }
        }
    }

    pub fn to_json_bytes(err: &DynamoError) -> Vec<u8> {
        let body = ErrorWireBody {
            __type: err.code.wire_type(),
            message: &err.message,
            cancellation_reasons: &err.cancellation_reasons,
        };
        serde_json::to_vec(&body).unwrap_or_else(|_| {
            br#"{"__type":"com.amazonaws.dynamodb.v20120810#InternalServerError","message":"error serialization failed"}"#.to_vec()
        })
    }

    pub fn to_http_response(err: &DynamoError, request_id: &str) -> Response<Full<Bytes>> {
        let payload = Self::to_json_bytes(err);
        let mut resp = Response::new(Full::new(Bytes::from(payload)));
        *resp.status_mut() = err.code.http_status();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(DYNAMO_JSON_CONTENT_TYPE),
        );
        if let Ok(val) = header::HeaderValue::from_str(request_id) {
            resp.headers_mut().insert("x-amzn-requestid", val);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_input_maps_to_validation_exception_400() {
        let mapped = DynamoErrorMapper::from_model_error(Error::invalid_input(
            "invalid filter",
            "line 1 column 5",
        ));
        assert_eq!(mapped.code, DynamoErrorCode::ValidationException);
        assert_eq!(mapped.code.http_status(), StatusCode::BAD_REQUEST);
        assert_eq!(mapped.message, "invalid filter: line 1 column 5");
    }
}
